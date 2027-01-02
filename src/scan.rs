mod paths;

use crate::{map, output};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::path::Path;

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
    ensure!(
        expected > 0
            && Some(expected) == report["summary"]["pages_checked"].as_u64()
            && report["scan"]["complete"] == true
            && expected == pages.len() as u64
            && Some(expected) == report["summary"]["coverage"]["total_pages"].as_u64(),
        "incomplete scan report: recorded coverage differs from the planned visits"
    );
    ensure!(
        report["started_at"].is_string()
            && report["target"].is_string()
            && report["first_visits"].is_array(),
        "invalid scan report metadata"
    );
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
                && page["api_calls"]
                    .as_array()
                    .is_some_and(|calls| calls.iter().all(|call| call["endpoint"]
                        .as_str()
                        .is_some_and(|endpoint| endpoint.split_once(' ').is_some())
                        && call["count"].is_u64()
                        && call["statuses"].is_array()))
                && page["metrics"].is_object()
                && page["dom_nodes"].is_u64()
                && page["request_count"].is_u64()
                && page.get("findings_count").is_none(),
            "scan report is missing map data for visit {}",
            index + 1
        );
    }
    Ok(())
}
