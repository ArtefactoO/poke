use super::{Mode, Report};
use crate::{config::Config, output};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{fs, path::Path};
use tempfile::{Builder, TempDir};
use tokio::time::Instant;

pub(super) fn capture_dir(out: &Path) -> Result<TempDir> {
    let screenshots = out.join("screenshots");
    fs::create_dir_all(&screenshots)?;
    Ok(Builder::new().prefix("scan-").tempdir_in(screenshots)?)
}

pub(super) fn finish(
    mut report: Report,
    config: &Config,
    out: &Path,
    mode: Mode,
    started: Instant,
    capture: Option<TempDir>,
    fatal: bool,
) -> Result<(Value, bool)> {
    if let Some(dir) = &capture {
        let generation = dir
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .context("missing screenshot directory name")?;
        for page in report.first_visits.iter_mut().chain(&mut report.pages) {
            if let Some(shot) = page["screenshot"].as_str() {
                page["screenshot"] = json!(format!("screenshots/{generation}/{shot}"));
            }
        }
    }
    let pages = std::mem::take(&mut report.pages);
    let first_visits = std::mem::take(&mut report.first_visits);
    let findings = std::mem::take(&mut report.findings);
    let suppressed = std::mem::take(&mut report.suppressed);
    let mut value = serde_json::to_value(report)?;
    value["pages"] = Value::Array(pages);
    value["first_visits"] = Value::Array(first_visits);
    value["findings"] = Value::Array(findings);
    value["suppressed"] = Value::Array(suppressed);
    if capture.is_some() {
        value["scan"] = json!({
            "pages_expected": config.routes.len() * config.viewports.len() * config.themes.len(),
            "complete": !fatal,
            "profile": {
                "route_id": config.routes.iter().map(|route| &route.id).collect::<Vec<_>>(),
                "viewport": config.viewports,
                "theme": config.themes,
            },
        });
    }
    let redactions = config
        .setup
        .as_ref()
        .map_or_else(Default::default, |setup| setup.redactions());
    redactions.apply(&mut value);
    for list in ["findings", "suppressed"] {
        crate::overlay::assign_ids(value[list].as_array_mut().unwrap());
    }
    if matches!(mode, Mode::Audit { .. } | Mode::Explore { .. }) {
        let report_path = out.join("report.json");
        let sheet = if mode.layout() {
            let start = Instant::now();
            let result = output::write_sheet(&value, &report_path, &out.join("sheet.html"));
            value["timing_ms"]["sheet"] = json!(start.elapsed().as_millis());
            result
        } else {
            Ok(())
        };
        value["timing_ms"]["total"] = json!(started.elapsed().as_millis());
        if let Some(dir) = capture {
            sheet?;
            output::write_atomic(&report_path, |file| {
                serde_json::to_writer_pretty(file, &value)?;
                Ok(())
            })?;
            let _ = dir.keep();
        } else {
            fs::write(report_path, serde_json::to_vec_pretty(&value)?)?;
            sheet?;
        }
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
