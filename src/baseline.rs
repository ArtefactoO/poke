use crate::output::{array, escaped, html, page_index, read_report, write_file, write_html};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::Path,
};

type PageKey<'a> = [&'a str; 3];

type AxeChecks<'a> = BTreeMap<&'a str, BTreeSet<[&'a str; 2]>>;

fn page_baselines(report: &Value) -> Vec<Value> {
    let mut axe = BTreeMap::<PageKey<'_>, AxeChecks<'_>>::new();
    let mut extra = BTreeMap::<PageKey<'_>, BTreeSet<[&str; 3]>>::new();
    for finding in array(report, "findings") {
        if finding["extra_inspector"] == true || finding["rule"] == "extra_inspector_error" {
            let identity = ["rule", "selector", "severity"]
                .map(|field| finding[field].as_str().unwrap_or_default());
            extra.entry(page_key(finding)).or_default().insert(identity);
            continue;
        }
        if finding["rule"] != "axe_violation" {
            continue;
        }
        if let Some(level @ ("error" | "warning")) = finding["severity"].as_str() {
            let rule = finding["actual"].as_str().unwrap_or_default();
            let id = rule.split_once(':').map_or(rule, |(id, _)| id);
            let selector = finding["selector"].as_str().unwrap_or_default();
            axe.entry(page_key(finding))
                .or_default()
                .entry(level)
                .or_default()
                .insert([id, selector]);
        }
    }
    page_index(report).into_iter().map(|(key, page)| {
        let metrics = &page["metrics"];
        let endpoints: BTreeSet<_> = array(page, "api_calls").iter().filter_map(|call| call["endpoint"].as_str()).collect();
        let anchors: BTreeSet<_> = strings(page, "tour_anchors");
        let checks = axe.get(&key);
        let count = |level| checks.and_then(|checks| checks.get(level)).map_or(0, BTreeSet::len);
        let mut baseline = json!({
            "route_id":key[0], "viewport":key[1], "theme":key[2],
            "final_url":page["final_url"], "modal_open":page["modal_open"],
            "search_collapsible":metrics["search_collapsible"], "search_width":metrics["search_width"],
            "drawer_widths":array(metrics, "drawer_widths"),
            "toolbar_controls_count":array(metrics,"toolbar_controls").len(),
            "header_actions_delta_y":metrics["header_actions_delta_y"],
            "api_endpoints":endpoints, "request_count":page["request_count"],
            "dom_nodes":page["dom_nodes"].as_u64().or_else(|| metrics["dom_nodes"].as_u64()),
            "axe_errors":count("error"), "axe_warnings":count("warning"),
            "axe_checks":checks.cloned().unwrap_or_default(),
            "css_layers":array(page, "css_layers"), "tour_anchors":anchors,
            "js_transfer_kb":metrics["js_transfer_kb"], "css_transfer_kb":metrics["css_transfer_kb"],
            "max_chunk_kb":metrics["max_chunk_kb"], "loaded_js_chunks":strings(metrics, "loaded_js_chunks"),
            "js_chunk_transfer_bytes":metrics["js_chunk_transfer_bytes"],
        });
        if let Some(findings) = extra.get(&key) {
            baseline["extra_findings"] = json!(findings);
        }
        baseline
    }).collect()
}

fn page_key(value: &Value) -> PageKey<'_> {
    ["route_id", "viewport", "theme"].map(|field| value[field].as_str().unwrap_or_default())
}

fn strings<'a>(page: &'a Value, key: &str) -> BTreeSet<&'a str> {
    array(page, key).iter().filter_map(Value::as_str).collect()
}

fn validate_page_objects(document: &Value, path: &Path) -> Result<()> {
    ensure!(
        array(document, "pages").iter().all(Value::is_object),
        "pages must contain only objects: {}",
        path.display()
    );
    Ok(())
}

fn read_complete_report(path: &Path) -> Result<Value> {
    let (path, report) = read_report(path)?;
    ensure!(
        !array(&report, "pages").is_empty() && report["summary"]["pages_checked"] != 0,
        "audit report has no checked pages"
    );
    validate_page_objects(&report, &path)?;
    for finding in array(&report, "findings") {
        if let Some(rule @ ("route_timeout" | "route_error" | "setup_error")) =
            finding["rule"].as_str()
        {
            anyhow::bail!("incomplete audit report: {rule}");
        }
    }
    Ok(report)
}

pub fn export(report: &Path, out: &Path) -> Result<()> {
    let report = read_complete_report(report)?;
    let mut document = serde_json::to_vec_pretty(&json!({
        "schema_version": 1, "target":report["target"], "pages":page_baselines(&report),
    }))?;
    document.push(b'\n');
    write_file(out, document)
}

fn bundle_growth(previous: &Value, next: &Value, key: PageKey<'_>) -> Option<Value> {
    let before = previous["js_transfer_kb"].as_f64()?;
    let after = next["js_transfer_kb"].as_f64()?;
    let before_tenths = (before * 10.0).round();
    let growth_tenths = (after * 10.0).round() - before_tenths;
    if growth_tenths < 300.0 || growth_tenths * 4.0 < before_tenths {
        return None;
    }
    let mut finding = json!({
        "route_id":key[0], "viewport":key[1], "theme":key[2],
        "rule":"bundle_js_growth", "severity":"error", "before":before, "after":after,
    });
    let old_chunks = strings(previous, "loaded_js_chunks");
    let mut added = BTreeSet::new();
    let mut added_bytes = 0.0;
    for transfer in array(next, "js_chunk_transfer_bytes") {
        if let (Some(chunk), Some(bytes)) = (transfer["chunk"].as_str(), transfer["bytes"].as_f64())
            && bytes > 0.0
            && !old_chunks.contains(chunk)
        {
            added.insert(chunk);
            added_bytes += bytes;
        }
    }
    if added_bytes >= 30.0 * 1024.0 {
        finding["details"] = json!({"new_chunks":added});
    }
    Some(finding)
}

fn compare(baseline: &Value, head: &Value) -> Vec<Value> {
    let head = page_index(head);
    let mut regressions = Vec::new();
    for (key, previous) in page_index(baseline) {
        let mut add = |rule: &str, before: Value, after: Value| {
            regressions.push(json!({"route_id":key[0], "viewport":key[1], "theme":key[2], "rule":rule, "before":before, "after":after}));
        };
        let Some(&next) = head.get(&key) else {
            add("page_missing", json!(true), json!(false));
            continue;
        };
        if previous["search_collapsible"] == true && next["search_collapsible"] == false {
            add("search_collapsible", json!(true), json!(false));
        }
        if previous["modal_open"] == false && next["modal_open"] == true {
            add("modal_blocking", json!(false), json!(true));
        }
        if let (Some(a), Some(b)) = (
            previous["request_count"].as_u64(),
            next["request_count"].as_u64(),
        ) && b > a
            && b >= a.saturating_mul(2)
        {
            add("request_count", json!(a), json!(b));
        }
        let previous_endpoints = strings(previous, "api_endpoints");
        let endpoints = strings(next, "api_endpoints");
        if endpoints.difference(&previous_endpoints).count() >= 3 {
            add("api_endpoints", json!(previous_endpoints), json!(endpoints));
        }
        let previous_anchors = strings(previous, "tour_anchors");
        let anchors = strings(next, "tour_anchors");
        let missing: Vec<_> = previous_anchors.difference(&anchors).copied().collect();
        if !missing.is_empty() {
            add("tour_anchors_missing", json!(missing), json!([]));
        }
        for (field, level) in [("axe_errors", "error"), ("axe_warnings", "warning")] {
            if let (Some(a), Some(b)) = (previous[field].as_u64(), next[field].as_u64())
                && b > a
            {
                add(field, json!(a), json!(b));
            } else if previous["axe_checks"].is_object() {
                let before = array(&previous["axe_checks"], level);
                let after = array(&next["axe_checks"], level);
                if after.iter().any(|finding| !before.contains(finding)) {
                    add(field, json!(before), json!(after));
                }
            }
        }
        let before = array(previous, "extra_findings");
        let added: Vec<_> = array(next, "extra_findings")
            .iter()
            .filter(|finding| {
                !before.iter().any(|known| {
                    known[0] == finding[0]
                        && known[1] == finding[1]
                        && (known[2] == finding[2] || known[2] == "error")
                })
            })
            .collect();
        if !added.is_empty() {
            add("extra_inspector_findings", json!(before), json!(added));
        }
        let a = array(previous, "drawer_widths");
        let b = array(next, "drawer_widths");
        if a.len() != b.len()
            || a.iter()
                .zip(b)
                .any(|(a, b)| match (a.as_f64(), b.as_f64()) {
                    (Some(a), Some(b)) => (a - b).abs() > 4.0,
                    _ => a != b,
                })
        {
            add("drawer_width_drift", json!(a), json!(b));
        }
        regressions.extend(bundle_growth(previous, next, key));
    }
    regressions
}

pub fn diff(baseline_path: &Path, head: &Path, out: &Path) -> Result<bool> {
    let baseline: Value = serde_json::from_slice(&fs::read(baseline_path)?)?;
    ensure!(
        baseline["schema_version"] == 1 && !array(&baseline, "pages").is_empty(),
        "invalid or empty baseline"
    );
    validate_page_objects(&baseline, baseline_path)?;
    let report = read_complete_report(head)?;
    let head = json!({"pages":page_baselines(&report)});
    let regressions = compare(&baseline, &head);
    write_file(
        &out.join("diff.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version":1, "regressions":regressions, "summary":{"regressions":regressions.len()},
        }))?,
    )?;
    let mut body = html("Poke baseline diff");
    writeln!(
        body,
        "<p>{} regressions</p><table><thead><tr><th>Page</th><th>Rule</th><th>Baseline</th><th>Head</th><th>Details</th></tr></thead><tbody>",
        regressions.len()
    )?;
    for regression in &regressions {
        let page = page_key(regression).join(" · ");
        writeln!(
            body,
            "<tr><td>{}</td><td>{}</td><td><pre>{}</pre></td><td><pre>{}</pre></td><td>{}</td></tr>",
            escaped(&page),
            escaped(regression["rule"].as_str().unwrap_or_default()),
            escaped(&regression["before"].to_string()),
            escaped(&regression["after"].to_string()),
            escaped(
                &strings(&regression["details"], "new_chunks")
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        )?;
    }
    body.push_str("</tbody></table>");
    write_html(&out.join("diff.html"), &body)?;
    Ok(!regressions.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bundle_growth_enforces_both_thresholds_and_attributes_new_transfer() {
        let baseline = json!({"pages":[{"route_id":"home", "js_transfer_kb":120.1,
            "loaded_js_chunks":["app.js"]}]});
        let mut head = json!({"pages":[{"route_id":"home", "js_transfer_kb":150.1,
            "loaded_js_chunks":["app.js", "assets/heavy.js", "cached.js"],
            "js_chunk_transfer_bytes":[{"chunk":"assets/heavy.js","bytes":30 * 1024},{"chunk":"cached.js","bytes":0}]}]});
        assert!(
            compare(&baseline, &head).is_empty(),
            "growth must reach 25%"
        );
        head["pages"][0]["js_transfer_kb"] = json!(150.2);
        let findings = compare(&baseline, &head);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule"], "bundle_js_growth");
        assert_eq!(findings[0]["severity"], "error");
        assert_eq!(findings[0]["before"], 120.1);
        assert_eq!(findings[0]["after"], 150.2);
        assert_eq!(
            findings[0]["details"]["new_chunks"],
            json!(["assets/heavy.js"])
        );
        head["pages"][0]["js_chunk_transfer_bytes"][0]["bytes"] = json!(1024);
        assert!(compare(&baseline, &head)[0]["details"].is_null());

        let small_baseline = json!({"pages":[{"route_id":"home", "js_transfer_kb":40.1}]});
        head["pages"][0]["js_transfer_kb"] = json!(70.0);
        assert!(
            compare(&small_baseline, &head).is_empty(),
            "growth must reach 30 KB"
        );
        head["pages"][0]["js_transfer_kb"] = json!(70.1);
        assert_eq!(
            compare(&small_baseline, &head)[0]["rule"],
            "bundle_js_growth"
        );
        let old_baseline = json!({"pages":[{"route_id":"home"}]});
        assert!(compare(&old_baseline, &head).is_empty());
    }

    #[test]
    fn compares_thresholds_and_missing_screens_without_images() {
        let baseline = json!({"pages":[{"route_id":"test","viewport":"360x800","theme":"dark",
            "search_collapsible":true,"request_count":5,"api_endpoints":["GET /a"],"tour_anchors":["foo","bar"],
            "modal_open":false,"axe_errors":1,"axe_warnings":2,"drawer_widths":[200]}]});
        let mut head = baseline.clone();
        let page = &mut head["pages"][0];
        page["search_collapsible"] = json!(false);
        page["request_count"] = json!(10);
        page["api_endpoints"] = json!(["GET /a", "GET /b", "GET /c", "GET /d"]);
        page["tour_anchors"] = json!(["foo"]);
        page["modal_open"] = json!(true);
        page["axe_errors"] = json!(2);
        page["axe_warnings"] = json!(3);
        page["drawer_widths"] = json!([204.1]);
        assert_eq!(
            compare(&baseline, &head)
                .iter()
                .map(|v| v["rule"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "search_collapsible",
                "modal_blocking",
                "request_count",
                "api_endpoints",
                "tour_anchors_missing",
                "axe_errors",
                "axe_warnings",
                "drawer_width_drift"
            ]
        );
        assert!(compare(&head, &head).is_empty());
        assert_eq!(
            compare(&baseline, &json!({"pages":[]}))[0]["rule"],
            "page_missing"
        );
    }
    #[test]
    fn detects_replaced_axe_finding_at_the_same_count() {
        let baseline = json!({"pages":[{"route_id":"test","viewport":"360x800","theme":"dark",
            "axe_errors":1,"axe_checks":{"error":[["button-name","#old"]]}}]});
        let mut head = baseline.clone();
        head["pages"][0]["axe_checks"]["error"][0][1] = json!("#new");
        assert_eq!(compare(&baseline, &head)[0]["rule"], "axe_errors");
    }
}
