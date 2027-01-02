mod findings;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use image::RgbImage;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::{Component, Path, PathBuf},
};

pub fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn label(value: &Value) -> String {
    escaped(
        &value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string()),
    )
}

pub fn html(title: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>
<style>
*{{box-sizing:border-box}} body{{margin:2rem;font:16px/1.5 system-ui;color:#172131;background:#f6f7fa}} h1,h2{{line-height:1.2}}
table{{width:100%;border-collapse:collapse;background:white}} td,th{{text-align:left;padding:.6rem;vertical-align:top;border-bottom:1px solid #d6dbe2;overflow-wrap:anywhere}} th{{background:#e8edf4}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:1rem}} figure{{margin:0;padding:1rem;background:white;border:1px solid #d6dbe2;border-radius:8px}}
figcaption{{margin-bottom:.5rem}} img{{width:100%;max-height:70vh;object-fit:contain;object-position:top left}} pre{{white-space:pre-wrap;overflow-wrap:anywhere;margin:0}}
</style><main><h1>{title}</h1>"#
    )
}

pub fn read_report(path: &Path) -> Result<(PathBuf, Value)> {
    let path = if path.is_dir() {
        path.join("report.json")
    } else {
        path.to_owned()
    };
    let report: Value = serde_json::from_slice(
        &fs::read(&path).with_context(|| format!("read {}", path.display()))?,
    )?;
    ensure!(
        report["schema_version"] == 1,
        "unsupported report schema: {}",
        report["schema_version"]
    );
    ensure!(
        report["pages"].is_array()
            && report["findings"].is_array()
            && report["summary"]["errors"].is_u64(),
        "invalid report: {}",
        path.display()
    );
    Ok((path, report))
}

pub(crate) fn validate_page_objects(document: &Value, path: &Path) -> Result<()> {
    ensure!(
        array(document, "pages").iter().all(Value::is_object),
        "pages must contain only objects: {}",
        path.display()
    );
    Ok(())
}

pub(crate) fn read_complete_report(path: &Path) -> Result<(PathBuf, Value)> {
    let (path, report) = read_report(path)?;
    let checked = report["summary"]["pages_checked"].as_u64();
    ensure!(
        checked.map_or(!array(&report, "pages").is_empty(), |count| count > 0),
        "audit report has no confirmed checks"
    );
    validate_page_objects(&report, &path)?;
    for finding in array(&report, "findings") {
        if let Some(rule @ ("route_timeout" | "route_error" | "setup_error")) =
            finding["rule"].as_str()
        {
            anyhow::bail!("incomplete audit report: {rule}");
        }
    }
    Ok((path, report))
}

fn screenshot(report: &Path, page: &Value) -> Result<PathBuf> {
    let relative = page["screenshot"]
        .as_str()
        .context("missing screenshot path")?;
    let relative = Path::new(relative);
    ensure!(
        relative
            .components()
            .all(|c| matches!(c, Component::Normal(_))),
        "invalid relative screenshot path"
    );
    Ok(report.parent().unwrap_or(Path::new(".")).join(relative))
}

pub fn write_file(out: &Path, data: impl AsRef<[u8]>) -> Result<()> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(out, data)?;
    Ok(())
}

pub fn write_atomic(out: &Path, write: impl FnOnce(&mut fs::File) -> Result<()>) -> Result<()> {
    publish_file(stage_file(out, write)?, out)
}

pub fn stage_file(
    out: &Path,
    write: impl FnOnce(&mut fs::File) -> Result<()>,
) -> Result<tempfile::NamedTempFile> {
    ensure!(!out.is_dir(), "output is a directory: {}", out.display());
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    write(file.as_file_mut())?;
    Ok(file)
}

pub fn publish_file(file: tempfile::NamedTempFile, out: &Path) -> Result<()> {
    file.persist(out)
        .with_context(|| format!("write {}", out.display()))?;
    Ok(())
}

pub fn write_html(out: &Path, body: &str) -> Result<()> {
    write_file(out, format!("{body}</main></html>"))
}

pub fn write_sheet(report: &Value, report_path: &Path, out: &Path) -> Result<()> {
    let mut body = html(&format!("Poke report · {}", label(&report["target"])));
    body.push_str("<h2>Summary</h2><table><thead><tr><th>Engine</th><th>Pages</th><th>Errors</th><th>Warnings</th></tr></thead><tbody>");
    write!(
        body,
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></tbody></table>",
        label(&report["engine"]),
        label(&report["summary"]["pages_checked"]),
        label(&report["summary"]["errors"]),
        label(&report["summary"]["warnings"])
    )?;
    let coverage = &report["summary"]["coverage"];
    if coverage.is_object() {
        write!(
            body,
            "<p>{} unique screens · {} blocked by a modal · duplicate routes {}</p>",
            label(&coverage["unique_screens"]),
            label(&coverage["blocked_by_modal"]),
            label(&coverage["duplicate_screen_routes"])
        )?;
    }
    body.push_str("<h2>Screenshots</h2><div class=\"grid\">");
    for page in array(report, "first_visits")
        .iter()
        .chain(array(report, "pages"))
    {
        let path = screenshot(report_path, page)?;
        let data =
            STANDARD.encode(fs::read(&path).with_context(|| format!("read {}", path.display()))?);
        let caption = format!(
            "{} · {} · {}",
            page["route_id"]
                .as_str()
                .map_or_else(|| "First visit".into(), escaped),
            label(&page["viewport"]),
            label(&page["theme"])
        );
        write!(
            body,
            "<figure><figcaption>{caption}</figcaption><img loading=\"lazy\" src=\"data:image/png;base64,{data}\" alt=\"{caption}\"></figure>"
        )?;
    }
    body.push_str("</div><h2>Findings</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Page</th><th>Selector</th><th>Actual</th><th>Expected</th></tr></thead><tbody>");
    for f in array(report, "findings") {
        write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{} · {} · {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            label(&f["rule"]),
            label(&f["severity"]),
            label(&f["route_id"]),
            label(&f["viewport"]),
            label(&f["theme"]),
            findings::control_label(f),
            label(&f["actual"]),
            label(&f["expected"])
        )?;
    }
    body.push_str("</tbody></table>");
    write_html(out, &body)
}

pub fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn pixel_diff(base: &RgbImage, head: &RgbImage) -> (u64, u64, f64) {
    let mut total = 0;
    let mut changed = 0;
    for y in 0..base.height().max(head.height()) {
        for x in 0..base.width().max(head.width()) {
            match (base.get_pixel_checked(x, y), head.get_pixel_checked(x, y)) {
                (Some(a), Some(b)) => {
                    total += 1;
                    changed += u64::from(a.0.iter().zip(b.0).any(|(a, b)| a.abs_diff(b) > 10));
                }
                (None, None) => {}
                _ => {
                    total += 1;
                    changed += 1;
                }
            }
        }
    }
    let percent = if total == 0 {
        0.0
    } else {
        changed as f64 * 100.0 / total as f64
    };
    (changed, total, percent)
}

const PAGE_KEYS: [&str; 3] = ["route_id", "viewport", "theme"];

fn key<'a, const N: usize>(value: &'a Value, fields: [&str; N]) -> [&'a str; N] {
    fields.map(|field| value[field].as_str().unwrap_or_default())
}

fn geometry(page: &Value) -> BTreeMap<&str, Value> {
    let metrics = &page["metrics"];
    let controls = array(metrics, "toolbar_controls");
    let tops: Vec<_> = controls
        .iter()
        .filter_map(|control| control["y"].as_f64())
        .collect();
    let top_delta = if tops.is_empty() {
        0.0
    } else {
        tops.iter().copied().fold(f64::NEG_INFINITY, f64::max)
            - tops.iter().copied().fold(f64::INFINITY, f64::min)
    };
    let mut result: BTreeMap<_, _> = metrics
        .as_object()
        .into_iter()
        .flatten()
        .map(|(field, value)| (field.as_str(), value.clone()))
        .collect();
    result.insert("toolbar_control_count", json!(controls.len()));
    result.insert(
        "toolbar_wrapped",
        json!(
            metrics["toolbar_wrapped"]
                .as_bool()
                .unwrap_or(top_delta > 8.0)
        ),
    );
    result
}

pub fn page_index(report: &Value) -> BTreeMap<[&str; 3], &Value> {
    array(report, "pages")
        .iter()
        .map(|page| (key(page, PAGE_KEYS), page))
        .collect()
}

fn single_route(pages: &BTreeMap<[&str; 3], &Value>) -> bool {
    pages.keys().map(|id| id[0]).collect::<BTreeSet<_>>().len() == 1
}

pub fn diff(base_path: &Path, head_path: &Path, out: &Path) -> Result<bool> {
    let (base_path, base) = read_complete_report(base_path)?;
    let (head_path, head) = read_complete_report(head_path)?;
    let mut base_pages = page_index(&base);
    let mut head_pages = page_index(&head);
    let allow_rename = single_route(&base_pages) && single_route(&head_pages);
    let shared: BTreeSet<_> = base_pages
        .keys()
        .filter(|id| head_pages.contains_key(*id))
        .copied()
        .collect();
    let [(base_findings, base_only), (head_findings, head_only)] = [&base, &head].map(|report| {
        array(report, "findings")
            .iter()
            .partition::<Vec<_>, _>(|f| shared.contains(&key(f, PAGE_KEYS)))
    });
    let changes = findings::compare(base_findings, head_findings);
    let coverage = json!({
        "shared":shared.len(), "base_only":base_pages.len() - shared.len(),
        "head_only":head_pages.len() - shared.len(),
    });

    let mut pairs = Vec::new();
    for id in shared {
        pairs.push((
            base_pages.remove(&id).unwrap(),
            head_pages.remove(&id).unwrap(),
        ));
    }
    if allow_rename {
        let head_variants: BTreeMap<_, _> =
            head_pages.keys().map(|&id| ((id[1], id[2]), id)).collect();
        let rename_pairs: Vec<_> = base_pages
            .keys()
            .filter_map(|&id| head_variants.get(&(id[1], id[2])).map(|&head| (id, head)))
            .collect();
        for (a, b) in rename_pairs {
            pairs.push((
                base_pages.remove(&a).unwrap(),
                head_pages.remove(&b).unwrap(),
            ));
        }
    }
    let mut body = html("Poke diff");
    body.push_str("<h2>Pixel and DOM geometry changes</h2><table><thead><tr><th>Base → head</th><th>Viewport · theme</th><th>Pixels changed</th><th>DOM geometry</th></tr></thead><tbody>");
    let mut pages = Vec::new();
    for (a, b) in pairs {
        let base_img = image::open(screenshot(&base_path, a)?)?.to_rgb8();
        let head_img = image::open(screenshot(&head_path, b)?)?.to_rgb8();
        let (changed, total, percent) = pixel_diff(&base_img, &head_img);
        let before = geometry(a);
        let after = geometry(b);
        let fields: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
        let changes: BTreeMap<_, _> = fields
            .into_iter()
            .filter(|field| before.get(field) != after.get(field))
            .map(|field| {
                (
                    field,
                    json!({"base":before.get(field),"head":after.get(field)}),
                )
            })
            .collect();
        write!(
            body,
            "<tr><td>{} → {}</td><td>{} · {}</td><td>{percent:.2}% ({changed}/{total})</td><td><pre>{}</pre></td></tr>",
            label(&a["route_id"]),
            label(&b["route_id"]),
            label(&b["viewport"]),
            label(&b["theme"]),
            escaped(&serde_json::to_string_pretty(&changes)?)
        )?;
        pages.push(json!({
            "base_route_id":a["route_id"], "head_route_id":b["route_id"],
            "viewport":b["viewport"], "theme":b["theme"], "pixel_diff_percent":percent,
            "changed_pixels":changed, "total_pixels":total, "dom_geometry_diff":changes,
        }));
    }
    body.push_str("</tbody></table>");
    for (label_text, unmatched) in [("Removed pages", &base_pages), ("Added pages", &head_pages)] {
        if unmatched.is_empty() {
            continue;
        }
        write!(body, "<h2>{label_text}</h2><ul>")?;
        for key in unmatched.keys() {
            write!(body, "<li>{}</li>", escaped(&key.join(" · ")))?;
        }
        body.push_str("</ul>");
    }

    for (title, entries) in [
        ("New findings", &changes.new),
        ("Resolved findings", &changes.resolved),
        ("Uncompared findings from base", &base_only),
        ("Uncompared findings from head", &head_only),
    ] {
        findings::write_list(&mut body, title, entries)?;
    }
    findings::write_overlay_changes(&mut body, &changes)?;
    let stats = |report: &Value| {
        json!({
            "errors":report["summary"]["errors"],
            "warnings":report["summary"]["warnings"].as_u64().unwrap_or_else(||
                array(report, "findings").iter().filter(|entry| entry["severity"] == "warning").count() as u64
            ),
            "pages_checked":report["summary"]["pages_checked"].as_u64()
                .unwrap_or_else(|| array(report, "pages").len() as u64),
        })
    };
    let result = json!({
        "schema_version":1,
        "base":base["target"], "head":head["target"], "pages":pages,
        "added_pages":head_pages.keys().collect::<Vec<_>>(), "removed_pages":base_pages.keys().collect::<Vec<_>>(),
        "new_findings":changes.new, "resolved_findings":changes.resolved,
        "changed_findings":changes.changed, "ambiguous_findings":changes.ambiguous,
        "coverage":coverage, "base_summary":stats(&base), "head_summary":stats(&head),
        "uncompared_findings":{"base":base_only,"head":head_only},
    });
    write_html(&out.join("diff.html"), &body)?;
    fs::write(out.join("diff.json"), serde_json::to_vec_pretty(&result)?)?;
    Ok(head["summary"]["errors"].as_u64().unwrap_or_default() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    #[test]
    fn compares_rgb_tolerance_and_image_extent() {
        let base = RgbImage::from_pixel(2, 1, Rgb([100, 100, 100]));
        let mut head = RgbImage::from_pixel(3, 1, Rgb([90, 110, 100]));
        head.put_pixel(1, 0, Rgb([100, 100, 111]));
        let (changed, total, percent) = pixel_diff(&base, &head);
        assert_eq!((changed, total), (2, 3));
        assert!((percent - 200.0 / 3.0).abs() < 1e-10);
    }

    #[test]
    fn keeps_findings_with_distinct_actuals() {
        let finding = |actual: &str| {
            json!({
                "route_id":"main", "viewport":"1440x900", "theme":"dark",
                "rule":"toolbar_wrap_or_height", "selector":"#toolbar", "actual":actual,
                "severity":"error",
            })
        };
        let wrap = finding("wrapped to multiple rows");
        let height = finding("control height delta");
        let head = [&wrap, &height];
        assert_eq!(findings::unmatched_findings(&head, &[]).len(), 2);
        assert_eq!(findings::unmatched_findings(&head, &[&wrap]), vec![&height]);
    }

    #[test]
    fn multi_route_diff_does_not_pair_different_routes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.json");
        let head = dir.path().join("head.json");
        let out = dir.path().join("diff");
        RgbImage::from_pixel(1, 1, Rgb([100, 100, 100]))
            .save(dir.path().join("shot.png"))
            .unwrap();
        let page = |route: &str| {
            json!({
                "route_id":route, "viewport":"1440x900", "theme":"dark",
                "screenshot":"shot.png", "metrics":{}
            })
        };
        let report = |changed: &str| {
            json!({
                "schema_version":1, "summary":{"errors":0}, "findings":[],
                "pages":[page("overview"), page(changed)],
            })
        };
        fs::write(&base, serde_json::to_vec(&report("certificates")).unwrap()).unwrap();
        fs::write(&head, serde_json::to_vec(&report("replacement")).unwrap()).unwrap();
        assert!(!diff(&base, &head, &out).unwrap());
        let delta: Value =
            serde_json::from_slice(&fs::read(out.join("diff.json")).unwrap()).unwrap();
        assert_eq!(delta["pages"].as_array().unwrap().len(), 1);
        assert_eq!(delta["pages"][0]["head_route_id"], "overview");
        assert_eq!(
            delta["added_pages"],
            json!([["replacement", "1440x900", "dark"]])
        );
        assert_eq!(
            delta["removed_pages"],
            json!([["certificates", "1440x900", "dark"]])
        );
    }

    #[test]
    fn extracts_toolbar_and_drawer_geometry() {
        let page =
            json!({"metrics":{"drawer_widths":[480,620], "toolbar_controls":[{"y":0},{"y":8.1}]}});
        let geometry = geometry(&page);
        assert_eq!(geometry["toolbar_wrapped"], true);
        assert_eq!(geometry["toolbar_control_count"], 2);
        assert_eq!(geometry["drawer_widths"], json!([480, 620]));
    }
}
