use crate::{config::Redactions, output::write_file};
use anyhow::{Result, ensure};
use clap::{Args, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};
use time::{Date, Month, OffsetDateTime};

#[derive(Args, Default)]
pub struct CiOptions {
    #[arg(long, value_enum)]
    annotations: Option<Annotations>,
    #[arg(long)]
    pub(crate) gitlab_codequality: Option<PathBuf>,
}

#[derive(Clone, ValueEnum)]
enum Annotations {
    Github,
}

impl CiOptions {
    pub fn emit(
        &self,
        findings: &Value,
        source: Option<&Path>,
        redactions: &Redactions,
    ) -> Result<()> {
        if self.annotations.is_none() && self.gitlab_codequality.is_none() {
            return Ok(());
        }
        let cwd = std::env::current_dir()?;
        let source = clean_path(source.unwrap_or(Path::new("poke.toml")));
        let relative = source.strip_prefix(&cwd).unwrap_or(&source);
        let path = if relative.is_absolute()
            || relative.starts_with("..")
            || relative.as_os_str().is_empty()
        {
            source
                .file_name()
                .unwrap_or(std::ffi::OsStr::new("poke.toml"))
                .to_string_lossy()
        } else {
            relative.to_string_lossy()
        };
        let path = redactions.text(&path);
        let mut quality = Vec::new();
        for finding in findings.as_array().into_iter().flatten() {
            let rule = field(finding, "rule");
            let (level, severity) = match finding["severity"].as_str() {
                Some("error") => ("error", "major"),
                Some("warning") => ("warning", "minor"),
                _ => continue,
            };
            let description = [
                "endpoint",
                "route_id",
                "viewport",
                "theme",
                "selector",
                "control_context",
                "detail",
                "actual",
            ]
            .map(|key| field(finding, key))
            .into_iter()
            .chain(finding["ingress"]["name"].as_str())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
            if self.annotations.is_some() {
                let title = github(rule).replace(':', "%3A").replace(',', "%2C");
                println!("::{level} title={title}::{}", github(&description));
            }
            if self.gitlab_codequality.is_some() {
                let fingerprint = finding["id"]
                    .as_str()
                    .filter(|_| rule == crate::overlay::RULE)
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        crate::overlay::fingerprint(&json!([rule, severity, path, description]))
                    });
                quality.push(json!({
                    "description": description, "check_name": rule, "fingerprint": fingerprint,
                    "severity": severity, "location": {"path": path, "lines": {"begin": 1}}
                }));
            }
        }
        if let Some(path) = &self.gitlab_codequality {
            write_file(path, serde_json::to_vec_pretty(&quality)?)?;
        }
        Ok(())
    }
}

fn clean_path(path: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(clean.components().next_back(), Some(Component::Normal(_))) =>
            {
                clean.pop();
            }
            Component::ParentDir if clean.has_root() => {}
            part => clean.push(part),
        }
    }
    clean
}

fn github(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn field<'a>(finding: &'a Value, key: &str) -> &'a str {
    finding[key].as_str().unwrap_or_default()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    rule: String,
    route: Option<String>,
    viewport: Option<String>,
    theme: Option<String>,
    #[serde(rename = "match")]
    text: Option<String>,
    reason: String,
    expires: Option<String>,
    #[serde(skip)]
    date: Option<Date>,
}

fn iso_date(text: &str) -> Option<Date> {
    let (year, rest) = text.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || ![year, month, day]
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let year = year.parse().ok()?;
    if year == 0 {
        return None;
    }
    Date::from_calendar_date(
        year,
        Month::try_from(month.parse::<u8>().ok()?).ok()?,
        day.parse().ok()?,
    )
    .ok()
}

impl Waiver {
    pub fn validate(&mut self, index: usize) -> Result<()> {
        self.rule = self.rule.trim().into();
        self.reason = self.reason.trim().into();
        ensure!(
            !self.rule.is_empty(),
            "ignore entry {index} requires a nonempty rule"
        );
        ensure!(
            !self.reason.is_empty(),
            "ignore entry {index} requires a nonempty reason"
        );
        if let Some(expires) = &self.expires {
            self.date = iso_date(expires);
            ensure!(
                self.date.is_some(),
                "ignore entry {index} requires expires in YYYY-MM-DD format (UTC)"
            );
        }
        Ok(())
    }

    fn expired(&self, today: Date) -> bool {
        self.date.is_some_and(|date| date < today)
    }

    fn matches(&self, finding: &Value) -> bool {
        let endpoint = field(finding, "endpoint");
        finding["rule"] == self.rule
            && self.route.as_deref().is_none_or(|route| {
                ["route_id", "path", "endpoint"]
                    .iter()
                    .any(|key| field(finding, key) == route)
                    || endpoint
                        .split_once(' ')
                        .is_some_and(|(_, path)| path == route)
            })
            && self
                .viewport
                .as_deref()
                .is_none_or(|viewport| finding["viewport"] == viewport)
            && self
                .theme
                .as_deref()
                .is_none_or(|theme| finding["theme"] == theme)
            && self.text.as_ref().is_none_or(|text| {
                let text = text.to_lowercase();
                ["detail", "actual", "selector", "endpoint"]
                    .iter()
                    .any(|key| field(finding, key).to_lowercase().contains(&text))
            })
    }
}

pub fn expired_findings(waivers: &[Waiver], today: Date) -> Vec<Value> {
    waivers.iter().enumerate().filter(|(_, waiver)| waiver.expired(today)).map(|(index, waiver)| {
        json!({
            "rule": "ignore_expired", "severity": "error",
            "detail": format!("Ignore entry {} for {} expired on {}", index + 1, waiver.rule, waiver.expires.as_deref().unwrap_or_default()),
        })
    }).collect()
}

pub fn apply_waivers(findings: &mut Vec<Value>, waivers: &[Waiver]) -> Vec<Value> {
    let today = OffsetDateTime::now_utc().date();
    let mut suppressed = Vec::new();
    findings.retain_mut(|finding| {
        if matches!(
            finding["rule"].as_str(),
            Some("route_error" | "route_timeout" | "setup_error" | "extra_inspector_error")
        ) || finding["savebar_transition"] == true
        {
            return true;
        }
        if let Some(waiver) = waivers
            .iter()
            .find(|waiver| !waiver.expired(today) && waiver.matches(finding))
        {
            finding["reason"] = json!(waiver.reason);
            suppressed.push(std::mem::take(finding));
            false
        } else {
            true
        }
    });
    findings.extend(expired_findings(waivers, today));
    suppressed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_utc_calendar_and_github_escaping() {
        for invalid in [
            "2026-02-29",
            "2024-02-30",
            "2024-2-29",
            "2000-00-01",
            "1900-02-29",
            "+024-02-29",
        ] {
            assert!(iso_date(invalid).is_none(), "{invalid}");
        }
        assert!(iso_date("2000-02-29").is_some());
        assert_eq!(github("x%\r\ny"), "x%25%0D%0Ay");
        let mut waiver: Waiver =
            toml::from_str("rule='r'\nreason='why'\nexpires='2032-03-01'").unwrap();
        waiver.validate(1).unwrap();
        assert!(!waiver.expired(iso_date("2032-03-01").unwrap()));
        assert!(waiver.expired(iso_date("2032-03-02").unwrap()));
    }
}
