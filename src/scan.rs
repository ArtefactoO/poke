mod paths;

use crate::{map, output, summary};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub use paths::prepare;

pub fn map_report(input: &Path, out: &Path, svg: Option<&Path>) -> Result<()> {
    let (path, report) = output::read_complete_report(input)?;
    validate(&report)?;
    let _locks = paths::prepare_map(&path, out, svg)?;
    map::write_map(&report, out, svg)
}

pub fn validate(report: &Value) -> Result<()> {
    let expected = report["scan"]["pages_expected"]
        .as_u64()
        .context("report was not produced by poke scan")?;
    let pages = output::array(report, "pages");
    let coverage = &report["summary"]["coverage"];
    ensure!(
        expected > 0
            && Some(expected) == report["summary"]["pages_checked"].as_u64()
            && report["scan"]["complete"] == true
            && expected == pages.len() as u64
            && Some(expected) == coverage["total_pages"].as_u64(),
        "incomplete scan report: recorded coverage differs from the planned visits"
    );
    ensure!(
        report["started_at"].is_string()
            && report["target"].is_string()
            && report["first_visits"].is_array(),
        "invalid scan report metadata"
    );
    ensure!(
        coverage["unique_screens"]
            .as_u64()
            .is_some_and(|count| count > 0 && count <= expected)
            && coverage["blocked_by_modal"].as_u64()
                == Some(
                    pages
                        .iter()
                        .filter(|page| page["modal_open"] == true)
                        .count() as u64
                )
            && coverage["duplicate_screen_routes"]
                .as_array()
                .is_some_and(|routes| routes.iter().all(Value::is_string)),
        "invalid scan coverage counters"
    );
    validate_findings(report)?;
    for (index, page) in pages.iter().enumerate() {
        ensure!(
            page["nav_links"].as_array().is_some_and(|links| links
                .iter()
                .all(|link| link["href"].is_string() && link["label"].is_string())),
            "scan report is missing valid navigation measurements for visit {}",
            index + 1
        );
        ensure!(
            [
                "route_id",
                "path",
                "viewport",
                "theme",
                "final_url",
                "screenshot"
            ]
            .iter()
            .all(|field| page[field].is_string())
                && page["modal_open"].is_boolean()
                && page["metrics"].is_object()
                && page["dom_nodes"].is_u64()
                && page["request_count"].is_u64()
                && page.get("findings_count").is_none(),
            "scan report is missing map data for visit {}",
            index + 1
        );
        ensure!(
            valid_api_calls(&page["api_calls"]),
            "invalid API operations for visit {}",
            index + 1
        );
    }
    validate_profile(&report["scan"]["profile"], pages)
}

const VISIT_FIELDS: [&str; 3] = ["route_id", "viewport", "theme"];

fn validate_profile(profile: &Value, pages: &[Value]) -> Result<()> {
    let field = |key: &str| -> Result<Vec<&str>> {
        profile[key]
            .as_array()
            .context("scan report is missing the planned visit profile")?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .context("invalid planned visit profile")
            })
            .collect()
    };
    let [routes, viewports, themes] = VISIT_FIELDS.map(field);
    let (routes, viewports, themes) = (routes?, viewports?, themes?);
    ensure!(
        routes
            .len()
            .checked_mul(viewports.len())
            .and_then(|n| n.checked_mul(themes.len()))
            == Some(pages.len()),
        "incomplete scan report: planned visit profile size differs from recorded visits"
    );

    let mut expected = BTreeMap::new();
    for route in routes {
        for &viewport in &viewports {
            for &theme in &themes {
                *expected.entry([route, viewport, theme]).or_insert(0_u64) += 1;
            }
        }
    }
    for page in pages {
        let key = VISIT_FIELDS.map(|field| page[field].as_str().unwrap_or_default());
        let Some(count) = expected.get_mut(&key).filter(|count| **count > 0) else {
            anyhow::bail!("scan report visits differ from the planned visit profile");
        };
        *count -= 1;
    }
    Ok(())
}

fn validate_findings(report: &Value) -> Result<()> {
    let summary = &report["summary"];
    let mut errors = 0;
    let mut warnings = 0;
    let mut rules = BTreeSet::new();
    for finding in report["findings"]
        .as_array()
        .context("missing scan findings")?
    {
        let (severity, rule) = summary::finding(finding)?;
        rules.insert(rule);
        errors += u64::from(severity == "error");
        warnings += u64::from(severity == "warning");
    }
    summary::finding_counts(summary, errors, warnings)?;
    ensure!(
        summary["warnings"].is_u64()
            && summary["rules_triggered"]
                .as_array()
                .is_some_and(|recorded| {
                    recorded.len() == rules.len()
                        && recorded.iter().map(Value::as_str).collect::<BTreeSet<_>>()
                            == rules.into_iter().map(Some).collect()
                }),
        "inconsistent scan finding totals or rules"
    );
    let suppressed = report["suppressed"]
        .as_array()
        .context("missing scan suppressed findings")?;
    ensure!(
        summary["suppressed"].as_u64() == Some(suppressed.len() as u64),
        "inconsistent suppressed findings"
    );
    for finding in suppressed {
        summary::finding(finding)?;
    }
    Ok(())
}

fn valid_api_calls(calls: &Value) -> bool {
    let Some(calls) = calls.as_array() else {
        return false;
    };
    calls.iter().all(|call| {
        let Some((method, path)) = call["endpoint"].as_str().and_then(|s| s.split_once(' ')) else {
            return false;
        };
        let method = method.replace(crate::config::REDACTED, "X");
        let token = !method.is_empty()
            && method
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte));
        let path_valid = path == "<non-HTTP URL>"
            || ((path.starts_with('/') || path.starts_with(crate::config::REDACTED))
                && !path
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '?' | '#')));
        token
            && path_valid
            && call["count"].as_u64().is_some_and(|count| count > 0)
            && call["statuses"].as_array().is_some_and(|statuses| {
                statuses.iter().all(|status| {
                    status
                        .as_u64()
                        .is_some_and(|code| (100..=999).contains(&code))
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_visit_multiplicity_after_redaction() {
        let profile = json!({
            "route_id": ["[REDACTED]", "[REDACTED]", "other"],
            "viewport": ["360x800", "360x800"],
            "theme": ["dark"],
        });
        let page = |route| json!({"route_id": route, "viewport": "360x800", "theme": "dark"});
        let mut pages = vec![page("[REDACTED]"); 4];
        pages.extend([page("other"), page("other")]);
        assert!(validate_profile(&profile, &pages).is_ok());
        pages.reverse();
        assert!(validate_profile(&profile, &pages).is_ok());
        pages[0] = page("[REDACTED]");
        assert!(validate_profile(&profile, &pages).is_err());
    }

    #[test]
    fn rejects_damaged_api_operations_and_keeps_real_empty_statuses() {
        for endpoint in [
            "POST /api/items",
            "PROPFIND /api/items",
            "GET <non-HTTP URL>",
            "[REDACTED] /api/items",
        ] {
            assert!(valid_api_calls(
                &json!([{"endpoint": endpoint, "count": 1, "statuses": []}])
            ));
        }
        for endpoint in [
            "POST ",
            " POST /api/items",
            "GET https://example.invalid/path",
            "GET /bad path",
        ] {
            assert!(!valid_api_calls(
                &json!([{"endpoint": endpoint, "count": 1, "statuses": [200]}])
            ));
        }
        assert!(!valid_api_calls(
            &json!([{"endpoint": "POST /api/items", "count": "1", "statuses": [200]}])
        ));
        assert!(!valid_api_calls(
            &json!([{"endpoint": "POST /api/items", "count": 1, "statuses": ["200"]}])
        ));
    }
}
