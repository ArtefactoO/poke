mod extra;
mod interactions;

use crate::{
    browser::{self, Browser},
    cdp::{AXE, Cdp, FaultAction, FaultMethod, FaultResult, required_str},
    config::{Config, Route, Thresholds, dimensions, route_path},
    setup::{self, screenshot, snapshot},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::{Duration, Instant, timeout};

#[derive(Serialize)]
pub struct Report {
    schema_version: u32,
    engine: &'static str,
    browser_binary: PathBuf,
    target: String,
    started_at: String,
    timing_ms: Timing,
    summary: Summary,
    pages: Vec<Value>,
    findings: Vec<Value>,
    first_visits: Vec<Value>,
    suppressed: Vec<Value>,
}

#[derive(Default, Serialize)]
struct Timing {
    total: u128,
    browser_launch: u128,
    layout: u128,
    chaos: u128,
    sheet: u128,
}

#[derive(Default, Serialize)]
struct Summary {
    pages_checked: usize,
    errors: usize,
    warnings: usize,
    suppressed: usize,
    rules_triggered: BTreeSet<String>,
    coverage: Value,
}

struct Case<'a> {
    route: &'a Route,
    viewport: &'a str,
    theme: &'a str,
    findings: Vec<Value>,
}

impl<'a> Case<'a> {
    fn new(route: &'a Route, viewport: &'a str, theme: &'a str) -> Self {
        Self {
            route,
            viewport,
            theme,
            findings: Vec::new(),
        }
    }

    fn push(&mut self, mut finding: Value) {
        finding["route_id"] = json!(self.route.id);
        finding["path"] = json!(self.route.path);
        finding["viewport"] = json!(self.viewport);
        finding["theme"] = json!(self.theme);
        if let Some(existing) = self.findings.iter_mut().find(|f| {
            f["rule"] == finding["rule"]
                && f["selector"] == finding["selector"]
                && f["actual"] == finding["actual"]
        }) {
            if finding["severity"] == "error" {
                existing["severity"] = json!("error");
            }
            for marker in ["extra_inspector", "savebar_transition"] {
                if finding[marker] == true {
                    existing[marker] = json!(true);
                }
            }
        } else {
            self.findings.push(finding);
        }
    }

    fn error(
        &mut self,
        rule: &str,
        selector: &str,
        rect: Value,
        actual: impl ToString,
        expected: impl ToString,
    ) {
        self.finding("error", rule, selector, rect, actual, expected);
    }

    fn finding(
        &mut self,
        severity: &str,
        rule: &str,
        selector: &str,
        rect: Value,
        actual: impl ToString,
        expected: impl ToString,
    ) {
        self.push(json!({
            "rule": rule, "severity": severity, "selector": selector,
            "rect": if rect.is_null() { json!({"x":0,"y":0,"width":0,"height":0}) } else { rect },
            "actual": actual.to_string(), "expected": expected.to_string(),
        }));
    }

    async fn navigate(&mut self, cdp: &mut Cdp, session: &str, url: &str) -> Result<Option<u64>> {
        let Some(failure) = cdp
            .navigate(session, url, &self.route.ready_selector)
            .await?
        else {
            return Ok(None);
        };
        self.error(
            "http_error_status",
            "document",
            Value::Null,
            format!("HTTP {} {}", failure.status, failure.url),
            "main document HTTP status < 400",
        );
        Ok(Some(failure.status))
    }

    fn route_failure(&mut self, error: &anyhow::Error) {
        let detail = format!("{error:#}");
        let rule = if detail.contains("timed out") || detail.contains("deadline has elapsed") {
            "route_timeout"
        } else {
            "route_error"
        };
        self.error(
            rule,
            "document",
            Value::Null,
            detail,
            "route completes the audit",
        );
    }

    fn collect_assets(&mut self, cdp: &Cdp, session: &str) {
        for (kind, path, detail) in cdp.broken_assets(session) {
            self.error(
                "broken_asset",
                path,
                Value::Null,
                format!("{kind}: {detail}"),
                "static resource loads successfully",
            );
        }
    }

    fn check_bundle(
        &mut self,
        metrics: &Value,
        script_paths: &BTreeSet<String>,
        thresholds: &Thresholds,
    ) {
        for (metric, limit) in [
            ("js_transfer_kb", thresholds.max_js_transfer_kb),
            ("max_chunk_kb", thresholds.max_chunk_kb),
            ("css_transfer_kb", thresholds.max_css_transfer_kb),
        ] {
            if let (Some(kb), Some(limit)) = (metrics[metric].as_f64(), limit)
                && kb > limit
            {
                self.finding(
                    "warning",
                    "bundle_budget_exceeded",
                    metric,
                    Value::Null,
                    format!("{kb:.1} KB"),
                    format!("at most {limit} KB"),
                );
            }
        }
        let forbidden = &self.route.forbidden_initial_chunks;
        if forbidden.is_empty() {
            return;
        }
        let matches = |chunk: &str| {
            forbidden.iter().any(|name| {
                let name = name.trim_start_matches('/');
                name == chunk || (!name.contains('/') && chunk.rsplit('/').next() == Some(name))
            })
        };
        for path in script_paths {
            let normalized = crate::cdp::normalized_chunk(path);
            let chunk = if matches(&normalized) {
                normalized.as_str()
            } else if matches(path) {
                path.as_str()
            } else {
                continue;
            };
            self.error(
                "lazy_chunk_leaked",
                chunk,
                Value::Null,
                chunk,
                "absent during the initial route load",
            );
        }
    }

    async fn inspect(&mut self, cdp: &mut Cdp, session: &str, config: &Config) -> Result<Value> {
        let v = cdp
            .eval(
                session,
                &format!(
                    "window.__pokeLayout({}, {}, {})",
                    config.thresholds.inspector_args(),
                    json!(cdp.poke_blocked_urls(session)),
                    self.route.savebar_revert_trigger.is_some()
                ),
            )
            .await?;

        let findings = v["findings"].as_array();
        for finding in findings.context("missing layout findings")? {
            self.push(finding.clone());
        }
        Ok(v["metrics"].clone())
    }
}

async fn visible(cdp: &mut Cdp, session: &str, selector: &str) -> Result<bool> {
    Ok(cdp.eval(session, &format!(
        "Boolean(document.querySelector({})?.checkVisibility({{opacityProperty:true,visibilityProperty:true}}))",
        json!(selector)
    )).await? == true)
}

async fn page_snapshot(cdp: &mut Cdp, session: &str, case: &Case<'_>) -> Result<Value> {
    let mut page = snapshot(cdp, session).await?;
    page["route_id"] = json!(case.route.id);
    page["path"] = json!(case.route.path);
    page["viewport"] = json!(case.viewport);
    page["theme"] = json!(case.theme);
    cdp.network_snapshot(session, &mut page);
    let metrics = &mut page["metrics"];
    if (metrics["js_decoded_kb"] == 0.0 || metrics["css_decoded_kb"] == 0.0)
        && let Ok(sizes) = cdp
            .eval(
                session,
                r#"(() => {
            const sizes = {js_decoded_kb: 0, css_decoded_kb: 0};
            for (const resource of performance.getEntriesByType('resource')) {
                const path = new URL(resource.name, location.href).pathname;
                if (resource.initiatorType === 'script' || /\.m?js$/i.test(path))
                    sizes.js_decoded_kb += resource.decodedBodySize || 0;
                else if (/\.css$/i.test(path))
                    sizes.css_decoded_kb += resource.decodedBodySize || 0;
            }
            return sizes;
        })()"#,
            )
            .await
    {
        for key in ["js_decoded_kb", "css_decoded_kb"] {
            if metrics[key] == 0.0
                && let Some(bytes) = sizes[key].as_f64()
            {
                metrics[key] = json!((bytes * 10.0 / 1024.0).round() / 10.0);
            }
        }
    }
    Ok(page)
}

fn merge_metrics(page: &mut Value, mut metrics: Value) -> Result<()> {
    page["metrics"]
        .as_object_mut()
        .context("missing network metrics")?
        .append(metrics.as_object_mut().context("missing layout metrics")?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn layout(
    cdp: &mut Cdp,
    session: &str,
    case: &mut Case<'_>,
    config: &Config,
    out: &Path,
    page: &mut Value,
    http_error: Option<u64>,
    no_axe: bool,
    mode: Mode,
) -> Result<()> {
    let route = case.route;
    if matches!(mode, Mode::Audit { layout: true, .. }) && route.savebar_revert_trigger.is_some() {
        page["savebar"] = interactions::unreached();
    }
    let redactions = config
        .setup
        .as_ref()
        .map_or_else(Default::default, |setup| setup.redactions());
    let shot = redactions.screenshot_name(format!(
        "screenshots/{}__{}__{}.png",
        route.id, case.viewport, case.theme
    ));
    screenshot(cdp, session, &out.join(&shot), &redactions).await?;
    page["screenshot"] = json!(shot);
    case.collect_assets(cdp, session);
    if let Some(status) = http_error {
        page["metrics"]["http_status"] = json!(status);
        ensure!(
            page.get("savebar").is_none(),
            "HTTP {status} prevented the SaveBar transition check"
        );
        return Ok(());
    }
    let mut metrics = case.inspect(cdp, session, config).await?;
    if matches!(mode, Mode::Audit { .. }) {
        case.extra_inspect(cdp, session, config).await;
    }

    metrics["axe_violations"] = json!(0);
    if !no_axe {
        cdp.eval(session, AXE).await?;
        let violations = cdp
            .eval(
                session,
                "window.axe.run().then(result => result.violations)",
            )
            .await?;
        let mut count = 0;
        for v in violations.as_array().context("missing axe violations")? {
            let severity = match v["impact"].as_str() {
                Some("critical" | "serious") => "error",
                Some("moderate") => "warning",
                _ => continue,
            };
            count += 1;
            for node in v["nodes"].as_array().into_iter().flatten() {
                let selector = node["target"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|part| {
                        part.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| part.to_string())
                    })
                    .collect::<Vec<_>>()
                    .join(" > ");
                case.finding(
                    severity,
                    "axe_violation",
                    &selector,
                    Value::Null,
                    format!(
                        "{}: {}",
                        v["id"].as_str().unwrap_or_default(),
                        v["description"].as_str().unwrap_or_default()
                    ),
                    v["helpUrl"]
                        .as_str()
                        .unwrap_or("no moderate, serious, or critical axe violations"),
                );
            }
        }
        metrics["axe_violations"] = json!(count);
    }

    interactions::probe(
        cdp,
        session,
        case,
        config,
        &mut metrics,
        page.get_mut("savebar"),
    )
    .await?;

    let (mut console, mut exceptions) = cdp.errors(session);
    case.collect_assets(cdp, session);
    let mut csp = cdp
        .eval(session, "window.__pokeCspViolations")
        .await?
        .as_array()
        .context("missing CSP guard")?
        .clone();
    let url = config.url(route)?;
    if let Some(trigger) = &route.second_drawer_trigger
        && dimensions(case.viewport)?.0 >= 1280
        && case.navigate(cdp, session, &url).await?.is_none()
    {
        cdp.click(session, trigger).await?;
        cdp.settle(session).await?;
        let alt = case.inspect(cdp, session, config).await?;
        let widths = metrics["drawer_widths"]
            .as_array_mut()
            .context("missing drawer widths")?;
        let main = widths.first().and_then(Value::as_f64);
        let alt_widths = alt["drawer_widths"]
            .as_array()
            .context("missing alternate drawer widths")?;
        let second = alt_widths.first().and_then(Value::as_f64);
        widths.extend(alt_widths.iter().cloned());
        if let (Some(a), Some(b)) = (main, second)
            && (a - b).abs() > 4.0
        {
            case.error(
                "drawer_width_mismatch",
                trigger,
                Value::Null,
                format!("drawer widths {a}px and {b}px"),
                "width difference <= 4px",
            );
        }
        let (more_console, more_exceptions) = cdp.errors(session);
        console.extend(more_console);
        exceptions.extend(more_exceptions);
        let more = cdp.eval(session, "window.__pokeCspViolations").await?;
        csp.extend(
            more.as_array()
                .context("missing CSP guard")?
                .iter()
                .cloned(),
        );
    }
    case.collect_assets(cdp, session);
    if matches!(mode, Mode::Audit { .. })
        && dimensions(case.viewport)? == (1440, 900)
        && case.theme == "dark"
        && case.navigate(cdp, session, &url).await?.is_none()
    {
        keyboard(cdp, session, case, &config.thresholds).await?;
        let (more_console, more_exceptions) = cdp.errors(session);
        console.extend(more_console);
        exceptions.extend(more_exceptions);
        let more = cdp.eval(session, "window.__pokeCspViolations").await?;
        csp.extend(
            more.as_array()
                .context("missing CSP guard")?
                .iter()
                .cloned(),
        );
    }
    case.collect_assets(cdp, session);
    metrics["console_errors"] = json!(console.len());
    metrics["page_errors"] = json!(exceptions.len());
    metrics["csp_violations"] = json!(csp.len());
    for (kind, messages) in [
        ("console.error", console),
        ("pageerror", exceptions),
        (
            "securitypolicyviolation",
            csp.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        ),
    ] {
        for message in messages {
            case.error(
                "console_or_csp_error",
                kind,
                Value::Null,
                message,
                "no console, page, or CSP errors",
            );
        }
    }
    merge_metrics(page, metrics)
}

async fn keyboard(
    cdp: &mut Cdp,
    session: &str,
    case: &mut Case<'_>,
    thresholds: &Thresholds,
) -> Result<()> {
    let focus_in_surface = format!(
        r#"(() => {{
        const focus = window.__pokeChaos.inspectFocusedElement();
        const selectors = [
            '[data-slot="drawer-content"], [data-slot="dialog-content"], [role="dialog"], dialog[open]',
            ...{}
        ];
        const surfaces = new Set();
        for (const selector of selectors) {{
            try {{
                for (const el of document.querySelectorAll(selector)) {{
                    const rect = el.getBoundingClientRect();
                    if (el.checkVisibility({{opacityProperty:true,visibilityProperty:true}})
                        && rect.width > 1 && rect.height > 1) surfaces.add(el);
                }}
            }} catch {{}}
        }}
        focus.openSurfaceCount = surfaces.size;
        focus.inSurface = Array.from(surfaces).some(el => el.contains(document.activeElement));
        return focus;
    }})()"#,
        json!(thresholds.surface_selectors)
    );
    for _ in 0..15 {
        cdp.key(session, "Tab").await?;
        let focus = cdp
            .eval(session, "window.__pokeChaos.inspectFocusedElement()")
            .await?;
        if focus["invisible"] == true {
            case.error(
                "invisible_tab_stop",
                focus["selector"].as_str().unwrap_or_default(),
                focus["rect"].clone(),
                "Tab focused an invisible control",
                "keyboard focus lands on a visible control",
            );
        }
    }
    if let Some(trigger) = &case.route.drawer_trigger {
        cdp.click(session, trigger).await?;
        cdp.settle(session).await?;
        let mut leak = None;
        for _ in 0..3 {
            cdp.key(session, "Tab").await?;
            let focus = cdp.eval(session, &focus_in_surface).await?;
            if focus["openSurfaceCount"].as_u64().unwrap_or(0) > 0 && focus["inSurface"] != true {
                leak.get_or_insert(focus);
            }
        }
        if let Some(focus) = leak {
            case.error(
                "surface_focus_trap",
                trigger,
                focus["rect"].clone(),
                format!(
                    "Tab escaped surface to {}",
                    focus["selector"].as_str().unwrap_or("body")
                ),
                "focus stays inside the open surface",
            );
        }
        cdp.key(session, "Escape").await?;
        cdp.settle(session).await?;
        let focus = cdp.eval(session, &focus_in_surface).await?;
        if focus["openSurfaceCount"].as_u64().unwrap_or(0) > 0 {
            case.error(
                "surface_focus_trap",
                trigger,
                Value::Null,
                "Escape left the non-dirty surface open",
                "Escape closes a non-dirty surface",
            );
        }
    }
    Ok(())
}

const TABLE_ROWS: &str = "window.__pokeChaos.snapshotTableRows()";

async fn watch_toasts(
    cdp: &mut Cdp,
    session: &str,
    point: (f64, f64),
    window_ms: u64,
    fault: bool,
) -> Result<Value> {
    cdp.eval(session, "window.__pokeChaos.startToastWatch()")
        .await?;
    if fault {
        cdp.fault_click(session, point).await?;
    } else {
        cdp.click_at(session, point).await?;
    }
    cdp.eval(session, &format!(
        "void(window.__pokeToastResult = new Promise(resolve => setTimeout(() => resolve(window.__pokeChaos.stopToastWatch()), {window_ms})))",
    )).await?;
    cdp.settle(session).await?;
    cdp.eval(session, "window.__pokeToastResult").await
}

fn verified(
    case: &mut Case<'_>,
    selector: &str,
    scenario: &str,
    result: FaultResult,
    expected: usize,
) -> bool {
    if result.confirmed < expected || result.opaque {
        let detail = if result.opaque {
            " (opaque no-cors response)".to_owned()
        } else if let Some(method) = result.other_method {
            format!(" (observed {method} instead of the configured method)")
        } else {
            String::new()
        };
        case.finding(
            "warning",
            "chaos_unverified",
            selector,
            Value::Null,
            format!(
                "{scenario}: confirmed delivery for {}/{expected} targeted requests after click{detail}",
                result.confirmed,
            ),
            "matching request intercepted and response delivered",
        );
        return false;
    }
    true
}

#[derive(Debug, PartialEq)]
enum MutationFeedback {
    Failure,
    Success,
    Ambiguous,
    None,
}

fn mutation_feedback(result: &Value) -> MutationFeedback {
    if result["visibleAlerts"].as_u64().unwrap_or_default() > 0 {
        return MutationFeedback::Failure;
    }
    let mut feedback = MutationFeedback::None;
    for item in result["items"].as_array().into_iter().flatten() {
        let tone = item["tone"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let text = item["text"]
            .as_str()
            .unwrap_or_default()
            .to_lowercase()
            .replace('’', "'");
        let words: Vec<_> = text
            .split(|c: char| !c.is_alphabetic() && c != '\'')
            .filter(|word| !word.is_empty())
            .collect();
        let failure = words.iter().any(|word| {
            matches!(
                *word,
                "unable"
                    | "cannot"
                    | "can't"
                    | "denied"
                    | "invalid"
                    | "rejected"
                    | "problem"
                    | "problems"
            ) || ["error", "fail", "ошибк", "отклон", "сбой", "невозможно"]
                .iter()
                .any(|stem| word.starts_with(stem))
        }) || text.contains("не удал");
        let success_word = |word: &str| {
            matches!(
                word,
                "saved"
                    | "created"
                    | "updated"
                    | "queued"
                    | "completed"
                    | "booked"
                    | "submitted"
                    | "sent"
                    | "deleted"
                    | "done"
                    | "ok"
            ) || [
                "success",
                "сохран",
                "создан",
                "выполн",
                "отправл",
                "готово",
                "успеш",
                "поставлен",
                "оформлен",
            ]
            .iter()
            .any(|stem| word.starts_with(stem))
        };
        let negated_success = words.iter().any(|word| {
            word.ends_with("n't") || matches!(*word, "not" | "no" | "never" | "не" | "нет")
        });

        if failure || negated_success || matches!(tone.as_str(), "error" | "danger" | "destructive")
        {
            return MutationFeedback::Failure;
        }
        if tone == "success" || words.iter().any(|word| success_word(word)) {
            feedback = MutationFeedback::Success;
        } else if feedback == MutationFeedback::None && !text.trim().is_empty() {
            feedback = MutationFeedback::Ambiguous;
        }
    }
    feedback
}

async fn chaos(cdp: &mut Cdp, session: &str, case: &mut Case<'_>, config: &Config) -> Result<()> {
    let route = case.route;
    let Some(settings) = &route.chaos else {
        return Ok(());
    };
    let url = config.url(route)?;
    for (status, trigger, pattern) in [
        (503, &settings.filter_trigger, &settings.filter_api_pattern),
        (401, &settings.auth_trigger, &settings.auth_api_pattern),
    ] {
        let (Some(trigger), Some(pattern)) = (trigger, pattern) else {
            ensure!(
                trigger.is_none() && pattern.is_none(),
                "chaos {status} requires both trigger and API pattern"
            );
            continue;
        };
        if case.navigate(cdp, session, &url).await?.is_some() {
            return Ok(());
        }
        let before = cdp.eval(session, TABLE_ROWS).await?;
        let point = cdp.point(session, trigger).await?;
        cdp.fault(
            session,
            pattern,
            FaultAction::Status(status),
            FaultMethod::Get,
        )
        .await?;
        cdp.fault_click(session, point).await?;
        let hits = cdp.end_fault(session, 1).await?;
        if hits.opaque {
            cdp.settle(session).await?;
        }
        if !verified(case, trigger, &format!("HTTP {status} GET"), hits, 1) {
            continue;
        }
        cdp.settle(session).await?;
        let after = cdp.eval(session, TABLE_ROWS).await?;
        let rows = after.as_array().context("missing table row snapshot")?;
        if status == 503
            && rows.iter().any(|row| {
                before
                    .as_array()
                    .is_some_and(|previous| previous.contains(row))
            })
        {
            case.error(
                "chaos_503_stale_rows",
                trigger,
                Value::Null,
                format!(
                    "previous rows still shown after 503 ({} visible)",
                    rows.len()
                ),
                "show an error or empty state without stale rows",
            );
        }
        if status == 401 && !rows.is_empty() {
            case.error(
                "chaos_401_data_leak",
                trigger,
                Value::Null,
                format!("{} rows still visible after 401", rows.len()),
                "clear protected rows",
            );
        }
        if rows.is_empty() {
            let counter = cdp
                .eval(session, "window.__pokeChaos.readCounterNumber()")
                .await?;
            if let Some(count) = counter["value"].as_u64().filter(|count| *count > 0) {
                case.finding(
                    "warning",
                    "stale_counter_on_error",
                    counter["selector"].as_str().unwrap_or(trigger),
                    Value::Null,
                    format!("HTTP {status}, {count} in counter with no visible rows"),
                    "counter reflects empty table",
                );
            }
        }
    }
    if (settings.refresh_trigger.is_some()
        || settings.focus_selector.is_some()
        || settings.touch_trigger.is_some()
        || settings.mutate_trigger.is_some())
        && case.navigate(cdp, session, &url).await?.is_some()
    {
        return Ok(());
    }
    if let Some(trigger) = &settings.refresh_trigger {
        let point = cdp.point(session, trigger).await?;
        cdp.eval(session, "window.__pokeChaos.startShiftWatch()")
            .await?;
        cdp.click_at(session, point).await?;
        cdp.settle(session).await?;
        let shift = cdp
            .eval(session, "window.__pokeChaos.stopShiftWatch()")
            .await?
            .as_f64()
            .context("missing shift magnitude")?;
        if shift > config.thresholds.cls_max_px {
            case.error(
                "chaos_layout_shift",
                trigger,
                Value::Null,
                format!("max shift={shift}px"),
                format!("max shift <= {}px", config.thresholds.cls_max_px),
            );
        }
    }
    if let Some(selector) = &settings.focus_selector {
        cdp.wait_for_selector(session, selector).await?;
        cdp.eval(
            session,
            &format!("document.querySelector({}).focus()", json!(selector)),
        )
        .await?;
        for (width, height) in [(360, 800), (1440, 900)] {
            cdp.resize(session, width, height).await?;
            cdp.frames(session).await?;
            let result = cdp
                .eval(
                    session,
                    &format!("window.__pokeChaos.checkActiveFocus({})", json!(selector)),
                )
                .await?;
            if result["ok"] != true {
                case.error(
                    "chaos_focus_lost_resize",
                    selector,
                    result["rect"].clone(),
                    format!("{width}x{height}: {result}"),
                    "focused element remains visible and clickable after resize",
                );
            }
        }
    }
    if let Some(trigger) = &settings.touch_trigger {
        let surface = settings.touch_popover.as_deref().unwrap_or(
            "[role='tooltip'], [role='menu'], [role='listbox'], [role='dialog'], :popover-open",
        );
        let visible_surfaces = format!(
            r#"Array.from(document.querySelectorAll({}), el => {{
                const r = el.getBoundingClientRect();
                if (r.width < 2 || r.height < 2 || r.right <= 0 || r.bottom <= 0
                    || r.left >= innerWidth || r.top >= innerHeight
                    || !el.checkVisibility({{opacityProperty:true,visibilityProperty:true}})) return null;
                return [el.localName, el.getAttribute('role'),
                    (el.innerText ?? el.textContent ?? '').trim(),
                    ...[r.left, r.top, r.width, r.height].map(Math.round)];
            }}).filter(signature => signature !== null)"#,
            json!(surface)
        );
        cdp.call(
            Some(session),
            "Emulation.setTouchEmulationEnabled",
            json!({"enabled":true, "maxTouchPoints":1}),
        )
        .await?;
        let point = cdp.point(session, trigger).await?;
        let before = cdp.eval(session, &visible_surfaces).await?;
        let mut before = before.as_array().context("missing touch surfaces")?.clone();
        cdp.tap_at(session, point).await?;
        cdp.frames(session).await?;
        let popups = cdp.eval(session, "window.__pokeCheckPopups()").await?;
        for finding in popups.as_array().context("missing popup findings")? {
            case.push(finding.clone());
        }
        cdp.settle(session).await?;
        let after = cdp.eval(session, &visible_surfaces).await?;
        let popover_opened = after
            .as_array()
            .context("missing touch surfaces")?
            .iter()
            .any(|signature| {
                if let Some(previous) = before.iter().position(|old| old == signature) {
                    before.swap_remove(previous);
                    false
                } else {
                    true
                }
            });
        let row_opened = if let Some(marker) = &settings.touch_row_marker {
            visible(cdp, session, marker).await?
        } else {
            false
        };
        if !popover_opened || row_opened {
            case.error(
                "chaos_touch_leak",
                trigger,
                Value::Null,
                format!("new popover visible={popover_opened}, row opened={row_opened}"),
                "new popover visible and underlying row closed",
            );
        }
        cdp.call(
            Some(session),
            "Emulation.setTouchEmulationEnabled",
            json!({"enabled":false}),
        )
        .await?;
    }
    if let Some(trigger) = &settings.mutate_trigger {
        // Reset touch/popover/focus state before measuring the mutation.
        if settings.touch_trigger.is_some() && case.navigate(cdp, session, &url).await?.is_some() {
            return Ok(());
        }
        let point = cdp.point(session, trigger).await?;
        let overlays = format!(
            "window.__pokeLayout({}).findings.filter(f => f.rule === 'overlay_occlusion')",
            config.thresholds.inspector_args()
        );
        let before = cdp.eval(session, &overlays).await?;
        let result =
            watch_toasts(cdp, session, point, config.timeouts.toast_window_ms, false).await?;
        let after = cdp.eval(session, &overlays).await?;
        let before = before
            .as_array()
            .context("missing initial overlay findings")?;
        for finding in after.as_array().context("missing overlay findings")? {
            if !before.iter().any(|item| {
                item["selector"] == finding["selector"] && item["actual"] == finding["actual"]
            }) {
                case.push(finding.clone());
            }
        }
        if result["addedCount"].as_u64().unwrap_or_default() > 1 {
            case.error(
                "chaos_duplicate_toast",
                trigger,
                Value::Null,
                format!("{} toasts", result["addedCount"]),
                "at most one toast per mutation",
            );
        }
    }
    if let (Some(trigger), Some(pattern)) = (&settings.mutate_trigger, &settings.mutate_api_pattern)
    {
        if case.navigate(cdp, session, &url).await?.is_some() {
            return Ok(());
        }
        let point = cdp.point(session, trigger).await?;
        cdp.fault(
            session,
            pattern,
            FaultAction::Status(500),
            FaultMethod::Mutation(settings.mutate_method),
        )
        .await?;
        let result =
            watch_toasts(cdp, session, point, config.timeouts.toast_window_ms, true).await?;
        let hits = cdp.end_fault(session, 1).await?;
        if verified(
            case,
            trigger,
            &format!("HTTP 500 {}", settings.mutate_method.as_str()),
            hits,
            1,
        ) {
            match mutation_feedback(&result) {
                MutationFeedback::Success => case.error(
                    "chaos_mutate_500_false_success",
                    trigger,
                    Value::Null,
                    format!("HTTP 500 produced success feedback {}", result["texts"]),
                    "HTTP 500 does not report success",
                ),
                MutationFeedback::Ambiguous => case.finding(
                    "warning",
                    "chaos_mutate_500_ambiguous",
                    trigger,
                    Value::Null,
                    format!("HTTP 500 produced ambiguous feedback {}", result["texts"]),
                    "HTTP 500 is reported as an error",
                ),
                MutationFeedback::Failure | MutationFeedback::None => {}
            }
        }
    }
    if let (Some(reset), Some(filter), Some(pattern)) = (
        &settings.filter_reset_trigger,
        &settings.filter_trigger,
        &settings.filter_api_pattern,
    ) {
        if case.navigate(cdp, session, &url).await?.is_some() {
            return Ok(());
        }
        cdp.click(session, reset).await?;
        cdp.settle(session).await?;
        let rows_a = cdp.eval(session, TABLE_ROWS).await?;
        cdp.click(session, filter).await?;
        cdp.settle(session).await?;
        let rows_b = cdp.eval(session, TABLE_ROWS).await?;
        if rows_a == rows_b {
            case.finding(
                "warning",
                "chaos_unverified",
                filter,
                Value::Null,
                "filter race: baseline filters produced identical row snapshots",
                "distinct baseline rows for reset and alternate filters",
            );
        } else {
            let reset_point = cdp.point(session, reset).await?;
            let filter_point = cdp.point(session, filter).await?;
            cdp.fault(
                session,
                pattern,
                FaultAction::DelayFirst(Duration::from_millis(800)),
                FaultMethod::Get,
            )
            .await?;
            cdp.fault_click(session, reset_point).await?;
            cdp.pump_for(Duration::from_millis(80)).await?;
            if cdp.fault_click(session, filter_point).await? {
                cdp.pump_for(Duration::from_millis(1100)).await?;
            }
            let hits = cdp.end_fault(session, 2).await?;
            if !verified(case, filter, "delayed filter GET race", hits, 2) {
                return Ok(());
            }
            cdp.settle(session).await?;
            if cdp.eval(session, TABLE_ROWS).await? == rows_a {
                case.error(
                    "chaos_stale_response_race",
                    filter,
                    Value::Null,
                    "delayed reset response replaced the newer filter rows",
                    "rows retain the result of the most recent filter",
                );
            }
        }
    }
    Ok(())
}

fn scan_dist(dir: &Path, findings: &mut Vec<Value>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("scan {}", dir.display()))? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            scan_dist(&entry.path(), findings)?;
        } else if kind.is_file() {
            let contents = fs::read(entry.path())?;
            if let Some(marker) = [b"dev-mock".as_slice(), b"mock-sso"]
                .iter()
                .find(|marker| contents.windows(marker.len()).any(|part| part == **marker))
            {
                findings.push(json!({
                    "rule":"dist_mock_marker", "severity":"error", "route_id":"", "viewport":"", "theme":"",
                    "selector":entry.path(), "rect":{"x":0,"y":0,"width":0,"height":0},
                    "actual":String::from_utf8_lossy(marker), "expected":"no development mock markers in distribution",
                }));
            }
        }
    }
    Ok(())
}

fn overlay_key(finding: &Value) -> [String; 5] {
    ["route_id", "viewport", "theme", "selector", "actual"]
        .map(|field| finding[field].as_str().unwrap_or_default().to_owned())
}

#[derive(Clone, Copy)]
pub enum Mode {
    Audit {
        layout: bool,
        chaos: bool,
        no_axe: bool,
    },
    Map,
    Init,
    Explore {
        max_routes: usize,
    },
}

impl Mode {
    fn layout(self) -> bool {
        matches!(
            self,
            Self::Audit { layout: true, .. } | Self::Explore { .. }
        )
    }
}

pub fn coverage(pages: &[Value]) -> Value {
    let mut groups = BTreeMap::<_, BTreeSet<_>>::new();
    let mut blocked = 0;
    for page in pages {
        if let Some(fingerprint) = page["content_fingerprint"].as_str() {
            groups
                .entry((
                    page["viewport"].as_str(),
                    page["theme"].as_str(),
                    fingerprint,
                ))
                .or_default()
                .insert(page["route_id"].as_str().unwrap_or_default());
        }
        blocked += usize::from(page["modal_open"] == true);
    }
    let unique = groups.len();
    let duplicates: BTreeSet<_> = groups
        .into_values()
        .filter(|routes| routes.len() > 1)
        .flatten()
        .collect();
    json!({
        "total_pages":pages.len(), "unique_screens":unique,
        "blocked_by_modal":blocked, "duplicate_screen_routes":duplicates,
    })
}

async fn context(cdp: &mut Cdp) -> Result<String> {
    let result = cdp
        .call(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach":true}),
        )
        .await?;
    Ok(required_str(&result, "browserContextId")?.to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn setup_context(
    cdp: &mut Cdp,
    session: &str,
    config: &Config,
    out: &Path,
    report: &mut Report,
    viewport: &str,
    theme: &str,
    suffix: &str,
    read_only: bool,
) -> Result<()> {
    let Some(setup_config) = &config.setup else {
        return Ok(());
    };
    let shot = setup_config.capture_first_visit.then(|| {
        setup_config.redactions().screenshot_name(format!(
            "screenshots/first-visit{suffix}__{viewport}__{theme}.png"
        ))
    });
    let path = shot.as_ref().map(|name| out.join(name));
    let result = setup::apply(
        cdp,
        session,
        &config.base_url,
        setup_config,
        path.as_deref(),
        read_only,
    )
    .await;
    if let Some(shot) = shot
        && path.is_some_and(|path| path.is_file())
    {
        report
            .first_visits
            .push(json!({"viewport":viewport, "theme":theme, "screenshot":shot}));
    }
    result?;
    cdp.call(Some(session), "Network.clearBrowserCache", json!({}))
        .await?;
    Ok(())
}

pub async fn run(
    config: &Config,
    out: &Path,
    chrome: Option<PathBuf>,
    mode: Mode,
    max_run_ms: u64,
) -> Result<(Value, bool)> {
    let started = Instant::now();
    let started_at = OffsetDateTime::now_utc().format(&Rfc3339)?;
    let chrome = browser::discover(chrome)?;
    let budget = Duration::from_millis(config.timeouts.step_timeout_ms);
    let launch_budget = budget
        .max(Duration::from_secs(5))
        .min(Duration::from_millis(max_run_ms));
    let (_browser, endpoint) = Browser::launch(&chrome, launch_budget)
        .await
        .context("Chromium startup")?;
    let mut cdp = Cdp::connect(
        &endpoint,
        budget,
        Duration::from_millis(config.timeouts.network_quiet_ms),
    )
    .await?;
    let mut report = Report {
        schema_version: 1,
        engine: if browser::is_shell(&chrome) {
            "poke-shell"
        } else {
            "poke"
        },
        browser_binary: chrome,
        target: config.name.clone(),
        started_at,
        timing_ms: Timing {
            browser_launch: started.elapsed().as_millis(),
            ..Timing::default()
        },
        summary: Summary::default(),
        pages: Vec::new(),
        findings: Vec::new(),
        first_visits: Vec::new(),
        suppressed: Vec::new(),
    };
    fs::create_dir_all(out)?;
    if mode.layout()
        || config
            .setup
            .as_ref()
            .is_some_and(|setup| setup.capture_first_visit)
    {
        fs::create_dir_all(out.join("screenshots"))?;
    }
    let mut fatal = false;
    let mut chaos_checked = 0;
    let collected = timeout(
        Duration::from_millis(max_run_ms).saturating_sub(started.elapsed()),
        async {
            if !matches!(mode, Mode::Audit { layout: false, .. }) {
                let start = Instant::now();
                let base = crate::config::parse_base(&config.base_url)?;
                for viewport in &config.viewports {
                    let (width, height) = dimensions(viewport)?;
                    for theme in &config.themes {
                        let ctx = context(&mut cdp).await?;
                        let explore = matches!(mode, Mode::Explore { .. });
                        if explore {
                            cdp.guard_explore(&ctx, base.origin()).await?;
                        }
                        let limit = match mode {
                            Mode::Explore { max_routes } => max_routes,
                            _ => usize::MAX,
                        };
                        let start_route = Route::discovered("start".into(), route_path(&base));
                        let mut queue: VecDeque<_> = if explore || config.routes.is_empty() {
                            std::iter::once(start_route.clone()).collect()
                        } else {
                            config.routes.iter().cloned().collect()
                        };
                        let mut prepared = None;
                        if config.setup.is_some() {
                            let (session, target) =
                                cdp.open(&ctx, width, height, theme, false).await?;
                            let result = setup_context(
                                &mut cdp,
                                &session,
                                config,
                                out,
                                &mut report,
                                viewport,
                                theme,
                                "",
                                explore,
                            )
                            .await;
                            if let Err(error) = result {
                                close_target(&mut cdp, &session, &target).await;
                                fatal = true;
                                let mut case = Case::new(&start_route, viewport, theme);
                                case.error(
                                    "setup_error",
                                    "document",
                                    Value::Null,
                                    format!("{error:#}"),
                                    "setup completes before audit",
                                );
                                report.findings.extend(case.findings);
                            } else if queue
                                .front()
                                .is_some_and(|route| route.path == start_route.path)
                            {
                                prepared = Some((session, target));
                            } else {
                                close_target(&mut cdp, &session, &target).await;
                            }
                        }
                        let mut paths: BTreeSet<_> =
                            queue.iter().map(|route| route.path.clone()).collect();
                        let mut screens = BTreeSet::new();
                        let mut visited = 0;
                        while let Some(route) = queue.pop_front() {
                            if visited >= limit {
                                break;
                            }
                            visited += 1;
                            let mut case = Case::new(&route, viewport, theme);
                            let reused = prepared.is_some();
                            let opened = match prepared.take() {
                                Some(target) => Ok(target),
                                None => cdp.open(&ctx, width, height, theme, false).await,
                            };
                            let result = if let Ok((session, target)) = opened {
                                let result = async {
                                    let status = if reused {
                                        cdp.wait_for_selector(&session, &route.ready_selector)
                                            .await?;
                                        None
                                    } else {
                                        case.navigate(&mut cdp, &session, &config.url(&route)?)
                                            .await?
                                    };
                                    let mut page = page_snapshot(&mut cdp, &session, &case).await?;
                                    if status.is_none()
                                        && matches!(
                                            mode,
                                            Mode::Map | Mode::Init | Mode::Explore { .. }
                                        )
                                    {
                                        page["nav_links"] =
                                            crate::map::links(&mut cdp, &session, explore).await?;
                                    }
                                    if status.is_none()
                                        && (explore
                                            || (matches!(mode, Mode::Map)
                                                && config.routes.is_empty()))
                                    {
                                        enqueue_links(&page, &base, &mut paths, &mut queue, limit);
                                    }
                                    let no_axe = matches!(mode, Mode::Audit { no_axe: true, .. });
                                    let is_new = !explore || screens.insert(screen_key(&page));
                                    if is_new {
                                        case.check_bundle(
                                            &page["metrics"],
                                            cdp.loaded_script_paths(&session),
                                            &config.thresholds,
                                        );
                                        if mode.layout() {
                                            let result = layout(
                                                &mut cdp, &session, &mut case, config, out,
                                                &mut page, status, no_axe, mode,
                                            )
                                            .await;
                                            if result.is_err() && page.get("savebar").is_some() {
                                                report.pages.push(page);
                                                return result;
                                            }
                                            result?;
                                        } else {
                                            case.collect_assets(&cdp, &session);
                                            if status.is_none() && matches!(mode, Mode::Map) {
                                                let metrics = case
                                                    .inspect(&mut cdp, &session, config)
                                                    .await?;
                                                merge_metrics(&mut page, metrics)?;
                                            }
                                        }
                                        report.pages.push(page);
                                    }
                                    if explore && is_new && status.is_none() {
                                        let mut tabs = BTreeSet::new();
                                        while visited < limit {
                                            cdp.begin_visit(&session);
                                            let Some(tab) = crate::map::click_next_tab(
                                                &mut cdp, &session, &tabs,
                                            )
                                            .await?
                                            else {
                                                break;
                                            };
                                            visited += 1;
                                            tabs.insert(tab.0);
                                            let state = Route::discovered(
                                                format!("{}-tab-{visited}", route.id),
                                                route.path.clone(),
                                            );
                                            let mut tab_case = Case::new(&state, viewport, theme);
                                            let result = async {
                                                cdp.settle(&session).await?;
                                                let mut page =
                                                    page_snapshot(&mut cdp, &session, &tab_case)
                                                        .await?;
                                                page["tab"] = json!(tab.1);
                                                page["nav_links"] =
                                                    crate::map::links(&mut cdp, &session, true)
                                                        .await?;
                                                enqueue_links(
                                                    &page, &base, &mut paths, &mut queue, limit,
                                                );
                                                if screens.insert(screen_key(&page)) {
                                                    tab_case.check_bundle(
                                                        &page["metrics"],
                                                        cdp.loaded_script_paths(&session),
                                                        &config.thresholds,
                                                    );
                                                    layout(
                                                        &mut cdp,
                                                        &session,
                                                        &mut tab_case,
                                                        config,
                                                        out,
                                                        &mut page,
                                                        None,
                                                        false,
                                                        mode,
                                                    )
                                                    .await?;
                                                    report.pages.push(page);
                                                }
                                                Ok::<(), anyhow::Error>(())
                                            }
                                            .await;
                                            let failed = result.is_err();
                                            if let Err(error) = result {
                                                fatal = true;
                                                tab_case.route_failure(&error);
                                            }
                                            report.findings.extend(tab_case.findings);
                                            if failed {
                                                break;
                                            }
                                        }
                                    }
                                    Ok::<(), anyhow::Error>(())
                                }
                                .await;
                                close_target(&mut cdp, &session, &target).await;
                                result
                            } else {
                                opened.map(|_| ())
                            };
                            if let Err(error) = result {
                                fatal = true;
                                case.route_failure(&error);
                            }
                            report.findings.extend(case.findings);
                        }
                        dispose_context(&mut cdp, &ctx).await?;
                    }
                }
                if mode.layout() && !config.thresholds.dist_dir.as_os_str().is_empty() {
                    scan_dist(&config.thresholds.dist_dir, &mut report.findings)?;
                }
                report.timing_ms.layout = start.elapsed().as_millis();
            }
            if matches!(mode, Mode::Audit { chaos: true, .. })
                && config.routes.iter().any(|route| route.chaos.is_some())
            {
                let start = Instant::now();
                let mut overlays: BTreeSet<_> = report
                    .findings
                    .iter()
                    .filter(|finding| finding["rule"] == "overlay_occlusion")
                    .map(overlay_key)
                    .collect();
                let ctx = context(&mut cdp).await?;
                if config.setup.is_some() {
                    let (session, target) = cdp.open(&ctx, 1440, 900, "dark", false).await?;
                    let result = setup_context(
                        &mut cdp,
                        &session,
                        config,
                        out,
                        &mut report,
                        "1440x900",
                        "dark",
                        "-chaos",
                        false,
                    )
                    .await;
                    close_target(&mut cdp, &session, &target).await;
                    result?;
                }
                for route in config.routes.iter().filter(|route| route.chaos.is_some()) {
                    let mut case = Case::new(route, "1440x900", "dark");
                    let result = match cdp.open(&ctx, 1440, 900, "dark", true).await {
                        Ok((session, target)) => {
                            let result = chaos(&mut cdp, &session, &mut case, config).await;
                            case.collect_assets(&cdp, &session);
                            close_target(&mut cdp, &session, &target).await;
                            result
                        }
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        fatal = true;
                        case.route_failure(&error);
                    } else {
                        chaos_checked += 1;
                    }
                    report
                        .findings
                        .extend(case.findings.into_iter().filter(|finding| {
                            finding["rule"] != "overlay_occlusion"
                                || overlays.insert(overlay_key(finding))
                        }));
                }
                dispose_context(&mut cdp, &ctx).await?;
                report.timing_ms.chaos = start.elapsed().as_millis();
            }
            Ok::<(), anyhow::Error>(())
        },
    )
    .await;
    if let Err(error) = collected.context("run timed out").and_then(|result| result) {
        fatal = true;
        let route = Route::discovered("run".into(), "/".into());
        let mut case = Case::new(&route, "", "");
        case.route_failure(&error);
        report.findings.extend(case.findings);
    }
    let _ = timeout(
        Duration::from_secs(1),
        cdp.call(None, "Browser.close", json!({})),
    )
    .await;
    drop(cdp);
    drop(_browser);
    report.summary.pages_checked = if mode.layout() || matches!(mode, Mode::Map | Mode::Init) {
        report.pages.len()
    } else {
        chaos_checked
    };
    report.summary.coverage = coverage(&report.pages);
    if matches!(mode, Mode::Audit { .. }) {
        if report.summary.pages_checked == 0 && !fatal {
            fatal = true;
            let route = Route::discovered("run".into(), "/".into());
            let mut case = Case::new(&route, "", "");
            case.route_failure(&anyhow::anyhow!(
                "audit completed without checking any pages"
            ));
            report.findings.extend(case.findings);
        }
        report.suppressed =
            crate::adoption::apply_waivers(&mut report.findings, &config.shared.waivers);
        report.summary.suppressed = report.suppressed.len();
    }
    for finding in &report.findings {
        match finding["severity"].as_str() {
            Some("error") => report.summary.errors += 1,
            Some("warning") => report.summary.warnings += 1,
            _ => {}
        }
        if let Some(rule) = finding["rule"].as_str() {
            report.summary.rules_triggered.insert(rule.to_owned());
        }
    }
    let mut value = serde_json::to_value(&report)?;
    let redactions = config
        .setup
        .as_ref()
        .map_or_else(Default::default, |setup| setup.redactions());
    redactions.apply(&mut value);
    if matches!(mode, Mode::Audit { .. } | Mode::Explore { .. }) {
        let report_path = out.join("report.json");
        let sheet = if mode.layout() {
            let start = Instant::now();
            let result = crate::output::write_sheet(&value, &report_path, &out.join("sheet.html"));
            value["timing_ms"]["sheet"] = json!(start.elapsed().as_millis());
            result
        } else {
            Ok(())
        };
        value["timing_ms"]["total"] = json!(started.elapsed().as_millis());
        fs::write(report_path, serde_json::to_vec_pretty(&value)?)?;
        sheet?;
    }
    if fatal {
        for finding in value["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| {
                matches!(
                    finding["rule"].as_str(),
                    Some("route_timeout" | "route_error" | "setup_error")
                )
            })
        {
            eprintln!(
                "poke: {}: {}",
                finding["route_id"],
                finding["actual"].as_str().unwrap_or_default()
            );
        }
    }
    Ok((value, fatal))
}

fn screen_key(page: &Value) -> (String, String) {
    (
        page["final_url"].as_str().unwrap_or_default().into(),
        page["content_fingerprint"]
            .as_str()
            .unwrap_or_default()
            .into(),
    )
}

fn enqueue_links(
    page: &Value,
    base: &url::Url,
    paths: &mut BTreeSet<String>,
    queue: &mut VecDeque<Route>,
    limit: usize,
) {
    for url in crate::map::discovered_links(page, base) {
        if paths.len() >= limit {
            break;
        }
        let path = route_path(&url);
        if paths.insert(path.clone()) {
            let id = crate::map::route_id(&path);
            queue.push_back(Route::discovered(id, path));
        }
    }
}

async fn close_target(cdp: &mut Cdp, session: &str, target: &str) {
    cdp.forget(session);
    let _ = cdp
        .call(None, "Target.closeTarget", json!({"targetId":target}))
        .await;
}

async fn dispose_context(cdp: &mut Cdp, ctx: &str) -> Result<()> {
    cdp.call(
        None,
        "Target.disposeBrowserContext",
        json!({"browserContextId":ctx}),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    #[test]
    fn forbids_original_and_normalized_script_paths() {
        let paths = BTreeSet::from(["assets/chunk-C7q9JLHI.js".into()]);
        for forbidden in [
            "chunk-C7q9JLHI.js",
            "assets/chunk-C7q9JLHI.js",
            "/assets/chunk-C7q9JLHI.js",
            "chunk.js",
            "assets/chunk.js",
        ] {
            let route = Route {
                forbidden_initial_chunks: vec![forbidden.into()],
                ..Route::discovered("home".into(), "/".into())
            };
            let mut case = Case::new(&route, "1440x900", "dark");
            case.check_bundle(&json!({}), &paths, &Thresholds::default());
            assert_eq!(case.findings.len(), 1, "{forbidden}");
            assert_eq!(case.findings[0]["rule"], "lazy_chunk_leaked");
            assert_eq!(case.findings[0]["severity"], "error");
        }
    }

    #[test]
    fn checks_opt_in_bundle_budgets_and_forbidden_chunks() {
        let route = super::Route {
            forbidden_initial_chunks: vec![
                "heavy.js".into(),
                "/views/charts.js".into(),
                "ignored.js".into(),
            ],
            ..super::Route::discovered("home".into(), "/".into())
        };
        let metrics = json!({
            "js_transfer_kb":100.0, "max_chunk_kb":60.0, "css_transfer_kb":4.0,
            "loaded_js_chunks":["app.js", "assets/heavy.js", "views/charts.js"],
        });
        let mut case = super::Case::new(&route, "1440x900", "dark");
        let script_paths = BTreeSet::from([
            "app-1234abcd.js".into(),
            "assets/heavy-9f8e7d6c.js".into(),
            "views/charts-C7q9JLHI.js".into(),
        ]);
        case.check_bundle(&metrics, &script_paths, &super::Thresholds::default());
        assert_eq!(case.findings.len(), 2);
        assert!(case.findings.iter().all(
            |finding| finding["rule"] == "lazy_chunk_leaked" && finding["severity"] == "error"
        ));

        let budgets = super::Thresholds {
            max_js_transfer_kb: Some(100.0),
            max_chunk_kb: Some(50.0),
            max_css_transfer_kb: Some(3.0),
            ..super::Thresholds::default()
        };
        case.check_bundle(&metrics, &script_paths, &budgets);
        let warnings: Vec<_> = case
            .findings
            .iter()
            .filter(|finding| finding["rule"] == "bundle_budget_exceeded")
            .collect();
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[0]["selector"], "max_chunk_kb");
        assert_eq!(warnings[1]["selector"], "css_transfer_kb");
        assert!(
            warnings
                .iter()
                .all(|finding| finding["severity"] == "warning")
        );
    }

    #[test]
    fn counts_screen_per_viewport_and_theme_and_groups_redirects() {
        let mut pages = Vec::new();
        for route in ["employees", "policies"] {
            for theme in ["light", "dark"] {
                pages.push(json!({"route_id":route,"viewport":"1440x900","theme":theme,
                    "content_fingerprint":"login","final_url":"/login","modal_open":true}));
            }
        }
        assert_eq!(
            coverage(&pages),
            json!({"total_pages":4,"unique_screens":2,"blocked_by_modal":4,
            "duplicate_screen_routes":["employees","policies"]})
        );
    }
}
