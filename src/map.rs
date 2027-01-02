use crate::{
    cdp::Cdp,
    config::{Config, Route, parse_base, route_path},
    output::{array, escaped, publish_file, stage_file, write_file},
};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};
use url::Url;

pub const DESTRUCTIVE_LABEL: &str = "delete|remove|destroy|revoke|reset|drop|purge|wipe|disable|terminate|kill|удал|сброс|отзыв|отозв|отключ|очист|отмен|уничтож|заверш";

const DISCOVERY: &str = r#"
const visible = el => el.checkVisibility({opacityProperty:true,visibilityProperty:true})
    && el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0;
const label = el => (el.getAttribute('aria-label') || el.textContent || '').replace(/\s+/g,' ').trim();
const unsafe = new RegExp(destructiveLabel, "i");
const destructive = el => unsafe.test(label(el) + ' ' + el.textContent);
const safeLink = el => {
    if (!el.matches('a[href]') || el.hasAttribute('download') ||
        (el.target && el.target.toLowerCase() !== '_self') ||
        destructive(el)) return false;
    try {
        const url = new URL(el.href, location.href);
        return url.origin === location.origin && /^https?:$/.test(url.protocol)
            && !unsafe.test(decodeURIComponent(url.pathname + url.search + url.hash))
            && !url.username && !url.password;
    } catch { return false; }
};
"#;

pub async fn links(cdp: &mut Cdp, session: &str, all_links: bool) -> Result<Value> {
    let selector = if all_links {
        "a[href]"
    } else {
        "nav a[href], aside a[href], header a[href], a[role=tab][href]"
    };
    cdp.eval(
        session,
        &format!(
            r#"(() => {{
        const destructiveLabel = {destructive};
        {DISCOVERY}
        return [...document.querySelectorAll({})].filter(el => visible(el) && safeLink(el))
            .map(el => ({{href: el.href, label: label(el)}}));
    }})()"#,
            json!(selector),
            destructive = json!(DESTRUCTIVE_LABEL)
        ),
    )
    .await
}

pub async fn click_next_tab(
    cdp: &mut Cdp,
    session: &str,
    visited: &BTreeSet<String>,
) -> Result<Option<(String, String)>> {
    let expression = format!(
        r#"(() => {{
        const destructiveLabel = {destructive};
        {DISCOVERY}
        const visited = new Set({});
        for (const [index, el] of [...document.querySelectorAll('[role="tab"]')].entries()) {{
            const name = label(el);
            const key = JSON.stringify([location.href, el.id || el.getAttribute('aria-controls') || index, name]);
            if (!name || visited.has(key) || destructive(el) || el.getAttribute('aria-selected') === 'true'
                || el.form || el.matches(':disabled') || el.closest('[aria-disabled="true"], form')
                || !visible(el) || (el.closest('a') && !safeLink(el))) continue;
            el.scrollIntoView({{block:'nearest',inline:'nearest'}});
            const r = el.getBoundingClientRect();
            const x = (Math.max(0,r.left) + Math.min(innerWidth,r.right)) / 2;
            const y = (Math.max(0,r.top) + Math.min(innerHeight,r.bottom)) / 2;
            const hit = document.elementFromPoint(x,y);
            if (el.contains(hit) && !hit.form && !hit.closest('form') &&
                (!hit.closest('a') || safeLink(hit.closest('a')))) return {{name,key,x,y}};
        }}
        return null;
    }})()"#,
        json!(visited),
        destructive = json!(DESTRUCTIVE_LABEL)
    );
    let tab = cdp.eval(session, &expression).await?;
    if let (Some(key), Some(name), Some(x), Some(y)) = (
        tab["key"].as_str(),
        tab["name"].as_str(),
        tab["x"].as_f64(),
        tab["y"].as_f64(),
    ) {
        cdp.click_at(session, (x, y)).await?;
        return Ok(Some((key.into(), name.into())));
    }
    Ok(None)
}

pub fn discovered_links(page: &Value, base: &Url) -> impl Iterator<Item = Url> {
    let base = base.clone();
    let final_url = page["final_url"]
        .as_str()
        .and_then(|value| Url::parse(value).ok());
    array(page, "nav_links").iter().filter_map(move |link| {
        let href = link["href"].as_str()?;
        let url = final_url.as_ref().unwrap_or(&base).join(href).ok()?;
        (url.origin() == base.origin()
            && matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none())
        .then_some(url)
    })
}

pub fn route_id(path: &str) -> String {
    let slug = path
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .take(40)
        .collect::<String>();
    let hash = path.bytes().fold(2166136261_u32, |hash, ch| {
        (hash ^ u32::from(ch)).wrapping_mul(16777619)
    });
    format!("route-{}-{hash:08x}", slug.trim_matches('-'))
}

#[derive(Serialize)]
struct Starter<'a> {
    name: &'a str,
    base_url: &'a str,
    viewports: [&'static str; 2],
    themes: [&'static str; 1],
    routes: Vec<StarterRoute>,
}

#[derive(Serialize)]
struct StarterRoute {
    id: String,
    path: String,
    ready_selector: &'static str,
}

pub fn write_init(config: &Config, report: &Value, path: &Path) -> Result<()> {
    let page = array(report, "pages")
        .first()
        .context("no page available for starter configuration")?;
    let base = parse_base(&config.base_url)?;
    let start = route_path(&base);
    let mut seen = BTreeSet::from([start.clone()]);
    let mut routes = vec![Route::discovered("start".into(), start)];
    for url in discovered_links(page, &base) {
        let path = route_path(&url);
        if seen.insert(path.clone()) {
            routes.push(Route::discovered(route_id(&path), path));
        }
    }
    let starter = Starter {
        name: &config.name,
        base_url: &config.base_url,
        viewports: ["1440x900", "360x800"],
        themes: ["dark"],
        routes: routes
            .into_iter()
            .map(|route| StarterRoute {
                id: route.id,
                path: route.path,
                ready_selector: "body",
            })
            .collect(),
    };
    let mut text = String::new();
    if page["modal_open"] == true {
        writeln!(
            text,
            "# First visit is blocked by a dialog: {}",
            inline_list(array(page, "modal_labels").iter().filter_map(Value::as_str))
        )?;
        text.push_str(
            "# Configure [setup] with the appropriate dismissal steps before auditing.\n",
        );
    }
    if !array(page, "tabs").is_empty() {
        writeln!(
            text,
            "# Visible tabs: {}",
            inline_list(
                array(page, "tabs")
                    .iter()
                    .filter_map(|tab| tab["label"].as_str())
            )
        )?;
    }
    if !array(page, "css_layers").is_empty() {
        writeln!(
            text,
            "# CSS layers: {}",
            inline_list(array(page, "css_layers").iter().filter_map(Value::as_str))
        )?;
    }
    text.push_str(&toml::to_string_pretty(&starter)?);
    write_file(path, text)
}

fn inline_list<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items
        .map(|value| value.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn md(value: &str) -> String {
    escaped(value)
        .replace('|', "&#124;")
        .replace('`', "&#96;")
        .replace(['\r', '\n'], " ")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace('*', "&#42;")
        .replace('_', "&#95;")
        .replace('\\', "&#92;")
}

fn label(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn names<'a>(page: &'a Value, field: &str, key: Option<&str>) -> impl Iterator<Item = &'a str> {
    array(page, field)
        .iter()
        .filter_map(move |entry| key.map_or(entry, |key| &entry[key]).as_str())
}

#[derive(Serialize)]
struct Map<'a> {
    schema_version: u32,
    target: &'a Value,
    routes: Vec<Screen<'a>>,
    coverage: &'a Value,
    findings: &'a [Value],
    first_visits: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<&'a str>,
}

#[derive(Serialize)]
struct Screen<'a> {
    #[serde(flatten)]
    page: &'a Value,
    findings_count: usize,
}

pub fn write_map(report: &Value, out: &Path, svg: Option<&Path>) -> Result<()> {
    let findings = array(report, "findings");
    fn screen(value: &Value) -> [&str; 3] {
        ["route_id", "viewport", "theme"].map(|key| label(&value[key]))
    }
    let mut counts = BTreeMap::new();
    for finding in findings {
        *counts.entry(screen(finding)).or_insert(0) += 1;
    }
    let map = Map {
        schema_version: 1,
        target: &report["target"],
        routes: array(report, "pages")
            .iter()
            .map(|page| Screen {
                page,
                findings_count: counts.get(&screen(page)).copied().unwrap_or_default(),
            })
            .collect(),
        coverage: &report["summary"]["coverage"],
        findings,
        first_visits: &report["first_visits"],
        started_at: report
            .get("scan")
            .and_then(|_| report["started_at"].as_str()),
    };
    let diagram = svg.map(|_| render_svg(&map)).transpose()?;
    let markdown = render_markdown(&map)?;
    let markdown_path = out.join("UIMAP.md");
    let json_path = out.join("uimap.json");
    let markdown = stage_file(&markdown_path, |file| {
        Ok(std::io::Write::write_all(file, markdown.as_bytes())?)
    })?;
    let json = stage_file(&json_path, |file| {
        Ok(serde_json::to_writer_pretty(file, &map)?)
    })?;
    if let Some((path, diagram)) = svg.zip(diagram) {
        let diagram = stage_file(path, |file| {
            Ok(std::io::Write::write_all(file, diagram.as_bytes())?)
        })?;
        publish_file(diagram, path)?;
    }
    publish_file(markdown, &markdown_path)?;
    publish_file(json, &json_path)
}

fn render_markdown(map: &Map<'_>) -> Result<String> {
    let mut markdown = format!("# UIMAP · {}\n\n", md(label(map.target)));
    if let Some(started_at) = map.started_at {
        writeln!(markdown, "Scan started at `{}`\n", md(started_at))?;
    }
    let coverage = map.coverage;
    writeln!(
        markdown,
        "{} visits · {} unique screens · {} blocked by a modal\n",
        coverage["total_pages"], coverage["unique_screens"], coverage["blocked_by_modal"]
    )?;
    if !map.findings.is_empty() {
        markdown.push_str("| Rule | Route | Viewport · theme | Details |\n|---|---|---|---|\n");
        for finding in map.findings {
            writeln!(
                markdown,
                "| {} | {} | {} · {} | {} |",
                md(label(&finding["rule"])),
                md(label(&finding["route_id"])),
                md(label(&finding["viewport"])),
                md(label(&finding["theme"])),
                md(label(&finding["actual"]))
            )?;
        }
        markdown.push('\n');
    }
    let mut by_route: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for entry in &map.routes {
        by_route
            .entry(label(&entry.page["route_id"]))
            .or_default()
            .push(entry);
    }
    for (route, entries) in by_route {
        writeln!(
            markdown,
            "## {} · `{}`\n",
            md(route),
            md(label(&entries[0].page["path"]))
        )?;
        for Screen {
            page,
            findings_count,
        } in entries
        {
            writeln!(
                markdown,
                "- **{} · {}** → `{}` · {} requests · {} DOM nodes · {} findings",
                md(label(&page["viewport"])),
                md(label(&page["theme"])),
                md(label(&page["final_url"])),
                page["request_count"],
                page["dom_nodes"],
                findings_count
            )?;
            let metrics = &page["metrics"];
            if let (Some(js), Some(css), Some(max_chunk)) = (
                metrics["js_transfer_kb"].as_f64(),
                metrics["css_transfer_kb"].as_f64(),
                metrics["max_chunk_kb"].as_f64(),
            ) {
                writeln!(
                    markdown,
                    "  - **Bundle transfer** · JS {js:.1} KB · CSS {css:.1} KB · largest JS chunk {max_chunk:.1} KB"
                )?;
                if let (Some(js), Some(css)) = (
                    metrics["js_decoded_kb"].as_f64(),
                    metrics["css_decoded_kb"].as_f64(),
                ) {
                    writeln!(
                        markdown,
                        "  - **Bundle decoded** · JS {js:.1} KiB · CSS {css:.1} KiB"
                    )?;
                }
                let chunks = inline_list(names(metrics, "loaded_js_chunks", None));
                if !chunks.is_empty() {
                    writeln!(markdown, "  - **Loaded JS chunks** · {}", md(&chunks))?;
                }
            }
            for (heading, field, key) in [
                ("Headings", "headings", None),
                ("Tabs", "tabs", Some("label")),
                ("Actions", "actions", None),
                ("Tour anchors", "tour_anchors", None),
                ("CSS layers", "css_layers", None),
                ("API", "api_calls", Some("endpoint")),
                ("Modal", "modal_labels", None),
            ] {
                let content = inline_list(names(page, field, key));
                if !content.is_empty() {
                    writeln!(markdown, "  - **{heading}** · {}", md(&content))?;
                }
            }
        }
        markdown.push('\n');
    }
    Ok(markdown)
}

fn svg_text(value: &str) -> String {
    escaped(&value.chars().filter(|&ch| matches!(ch, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')).collect::<String>())
}

fn wrap(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if line.chars().count() + word.chars().count() + 1 > 42 && !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        for ch in word.chars() {
            if line.chars().count() >= 42 {
                lines.push(std::mem::take(&mut line));
            }
            line.push(ch);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

fn render_svg(map: &Map<'_>) -> Result<String> {
    const BADGE_LIMIT: usize = 44;
    let mut body = String::new();
    let mut y = 116;
    for Screen {
        page,
        findings_count,
    } in &map.routes
    {
        let mut routes = Vec::new();
        routes.extend(wrap(label(&page["path"])));
        routes.extend(wrap(label(&page["final_url"])));
        routes.extend(
            names(page, "tabs", Some("label")).flat_map(|name| wrap(&format!("Tab · {name}"))),
        );
        let surfaces: Vec<_> = names(page, "headings", None)
            .chain(names(page, "modal_labels", None))
            .chain(names(page, "actions", None))
            .flat_map(wrap)
            .chain(
                names(page, "tour_anchors", None).flat_map(|name| wrap(&format!("Tour · {name}"))),
            )
            .collect();
        let endpoints: Vec<_> = array(page, "api_calls")
            .iter()
            .flat_map(|entry| {
                wrap(&format!(
                    "{} · ×{}",
                    label(&entry["endpoint"]),
                    entry["count"]
                ))
            })
            .collect();
        let tallest = [routes.len(), surfaces.len(), endpoints.len()]
            .into_iter()
            .max()
            .unwrap_or_default();
        let height = 66 + tallest.max(1) * 21;
        let mid = y + height / 2;
        for x in [400, 798] {
            writeln!(
                body,
                r##"<path d="M{x} {mid}h18m-6 -5l6 5-6 5" fill="none" stroke="#7186a4" stroke-width="2"/>"##
            )?;
        }
        for (column, lines) in [routes, surfaces, endpoints].into_iter().enumerate() {
            let x = 24 + column * 398;
            let tx = x + 15;
            let baseline = y + 26;
            writeln!(
                body,
                r#"<rect x="{x}" y="{y}" width="376" height="{height}" rx="10" class="card"/>"#
            )?;
            let badge = match column {
                0 => {
                    let profile = format!(
                        " · {} · {}",
                        label(&page["viewport"]),
                        label(&page["theme"])
                    );
                    let route: String = label(&page["route_id"])
                        .chars()
                        .take(BADGE_LIMIT.saturating_sub(profile.chars().count()))
                        .collect();
                    format!("{route}{profile}")
                }
                1 => {
                    if page["modal_open"] == true {
                        "MODAL OPEN".to_owned()
                    } else {
                        "VISIBLE CONTENT".to_owned()
                    }
                }
                _ => format!(
                    "{} requests · {} findings",
                    page["request_count"], findings_count
                ),
            };
            let badge = badge.chars().take(BADGE_LIMIT).collect::<String>();
            writeln!(
                body,
                r#"<text x="{tx}" y="{baseline}" class="badge">{}</text>"#,
                svg_text(&badge)
            )?;
            if lines.is_empty() {
                writeln!(body, r#"<text x="{tx}" y="{}">—</text>"#, y + 51)?;
            }
            for (index, line) in lines.iter().enumerate() {
                writeln!(
                    body,
                    r#"<text x="{tx}" y="{}">{}</text>"#,
                    y + 51 + index * 21,
                    svg_text(line)
                )?;
            }
        }
        y += height + 18;
    }
    let title = svg_text(label(map.target));
    let source = svg_text(map.started_at.unwrap_or_default());
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="1242" height="{y}" viewBox="0 0 1242 {y}" role="img" aria-labelledby="title">
<title id="title">UI map · {title}</title>
<desc>{source}</desc>
<style>text{{font:14px ui-monospace,Menlo,monospace;fill:#25324a}}.heading{{font:bold 17px system-ui;fill:#334d75}}.badge{{font-weight:bold;fill:#164e78}}.card{{fill:white;stroke:#cbd6e5}}</style>
<rect width="100%" height="100%" fill="#eff3f9"/>
<text x="24" y="46" style="font:bold 26px system-ui">UI map · {title}</text>
<text x="24" y="92" class="heading">Routes / tabs</text>
<text x="422" y="92" class="heading">Surfaces / tour anchors</text>
<text x="820" y="92" class="heading">Normalized API endpoints</text>
{body}</svg>
"##
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn svg_contains_columns_connectors_and_escaped_content() {
        let svg = render_svg(&Map {
            schema_version: 1,
            target: &json!("A<&"),
            routes: vec![Screen {
                page: &json!({"path":"/<x>", "route_id":"test", "viewport":"360x800",
                    "actions":["A & B"], "api_calls":[{"endpoint":"GET /x","count":1}],
                    "request_count":4}),
                findings_count: 1,
            }],
            coverage: &Value::Null,
            findings: &[],
            first_visits: &Value::Null,
            started_at: None,
        })
        .unwrap();
        assert!(svg.contains("xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(
            svg.contains("A&lt;&amp;") && svg.contains("/&lt;x&gt;") && svg.contains("A &amp; B")
        );
        assert!(
            svg.contains("<path")
                && svg.contains("4 requests · 1 findings")
                && svg.contains("GET /x")
        );
        assert!(!svg_text("hello\0world").contains('\0'));
    }
}
