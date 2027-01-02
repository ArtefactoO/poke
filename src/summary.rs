use crate::{output::array, overlay};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs::{self, File},
    io::{BufReader, Write as _},
    path::Path,
};

const EXAMPLE_FIELDS: [&str; 4] = ["route_id", "viewport", "theme", "selector"];
const GROUP_LIMIT: usize = 8;
const EXAMPLE_LIMIT: usize = 2;

pub(crate) fn run(path: &Path) -> Result<()> {
    ensure!(
        fs::metadata(path)
            .context("cannot read report file")?
            .is_file(),
        "expected a report file"
    );
    let file = File::open(path).context("cannot open report file")?;
    let document: Value = serde_json::from_reader(BufReader::new(file))
        .map_err(|_| anyhow::anyhow!("invalid report JSON"))?;
    ensure!(document["schema_version"] == 1, "unsupported report schema");
    let mut out = String::new();
    if document.get("new_findings").is_some() {
        diff(&document, &mut out)?;
    } else {
        audit(&document, &mut out)?;
    }
    writeln!(
        out,
        "Full result: {}",
        display(&path.to_string_lossy(), 180)
    )?;
    std::io::stdout().lock().write_all(out.as_bytes())?;
    Ok(())
}

fn list<'a>(document: &'a Value, field: &str) -> Result<&'a [Value]> {
    document[field]
        .as_array()
        .map(Vec::as_slice)
        .with_context(|| format!("invalid report field: {field}"))
}

fn count(document: &Value, field: &str) -> Result<u64> {
    document[field]
        .as_u64()
        .with_context(|| format!("invalid report counter: {field}"))
}

fn optional_count(document: &Value, field: &str, fallback: u64) -> Result<u64> {
    document
        .get(field)
        .map_or(Ok(fallback), |_| count(document, field))
}

fn screen(page: &Value, fields: [&str; 3]) -> bool {
    fields
        .iter()
        .all(|field| page[field].as_str().is_some_and(|text| !text.is_empty()))
}

pub(crate) fn finding(value: &Value) -> Result<(&str, &str)> {
    let rule = value["rule"]
        .as_str()
        .filter(|rule| !rule.trim().is_empty())
        .context("invalid finding rule")?;
    let level = match value["severity"].as_str() {
        Some(level @ ("error" | "warning")) => level,
        _ => anyhow::bail!("invalid finding severity"),
    };
    ensure!(
        EXAMPLE_FIELDS
            .iter()
            .all(|field| value.get(field).is_none_or(Value::is_string)),
        "invalid finding location"
    );
    Ok((level, rule))
}

pub(crate) fn finding_counts(summary: &Value, errors: u64, warnings: u64) -> Result<()> {
    ensure!(
        count(summary, "errors")? == errors
            && optional_count(summary, "warnings", warnings)? == warnings,
        "inconsistent audit counters"
    );
    Ok(())
}

fn audit(report: &Value, out: &mut String) -> Result<()> {
    let pages = list(report, "pages")?;
    ensure!(
        pages
            .iter()
            .all(|page| screen(page, ["route_id", "viewport", "theme"])),
        "invalid audit page"
    );
    if let Some(engine) = report.get("engine") {
        ensure!(
            matches!(engine.as_str(), Some("poke" | "poke-shell")),
            "unsupported report engine"
        );
    }
    let findings = list(report, "findings")?;
    let groups = Groups::from(findings.iter().map(|value| (value, None)))?;
    let summary = &report["summary"];
    let checked = optional_count(summary, "pages_checked", pages.len() as u64)?;
    ensure!(
        checked >= pages.len() as u64 && (checked > 0 || summary.get("pages_checked").is_some()),
        "inconsistent audit counters"
    );
    finding_counts(summary, groups.errors as u64, groups.warnings() as u64)?;
    let suppressed = optional_count(
        summary,
        "suppressed",
        array(report, "suppressed").len() as u64,
    )?;
    if report.get("suppressed").is_some() {
        ensure!(
            list(report, "suppressed")?.len() as u64 == suppressed,
            "inconsistent suppressed findings"
        );
    }
    let incomplete = checked == 0
        || findings.iter().any(|entry| {
            matches!(
                entry["rule"].as_str(),
                Some("route_timeout" | "route_error" | "setup_error")
            )
        });
    let state = if incomplete {
        "Incomplete audit"
    } else {
        "Saved audit"
    };
    writeln!(
        out,
        "{state}: {checked} checked, {} recorded screens, {suppressed} suppressed",
        pages.len()
    )?;
    let mut limit = GROUP_LIMIT;
    groups.write(out, "Findings", &mut limit)
}

fn diff(document: &Value, out: &mut String) -> Result<()> {
    let pages = list(document, "pages")?;
    ensure!(
        document.get("base").is_some()
            && document.get("head").is_some()
            && pages
                .iter()
                .all(|page| screen(page, ["base_route_id", "viewport", "theme"])
                    && screen(page, ["head_route_id", "viewport", "theme"])),
        "invalid comparison pages"
    );
    let shared = pages
        .iter()
        .filter(|page| page["base_route_id"] == page["head_route_id"])
        .count() as u64;
    let renamed = pages.len() as u64 - shared;
    let mut only = [0; 2];
    for (index, field) in ["removed_pages", "added_pages"].into_iter().enumerate() {
        let pages = list(document, field)?;
        ensure!(
            pages
                .iter()
                .all(|page| page.as_array().is_some_and(|parts| parts.len() == 3
                    && parts
                        .iter()
                        .all(|part| part.as_str().is_some_and(|text| !text.is_empty())))),
            "invalid comparison coverage"
        );
        only[index] = pages.len() as u64 + renamed;
    }
    let coverage = &document["coverage"];
    if document.get("coverage").is_some() {
        ensure!(
            [
                count(coverage, "shared")?,
                count(coverage, "base_only")?,
                count(coverage, "head_only")?
            ] == [shared, only[0], only[1]],
            "inconsistent comparison coverage"
        );
    }

    let grouped =
        |document, field| Groups::from(list(document, field)?.iter().map(|value| (value, None)));
    let directional = [
        grouped(document, "resolved_findings")?,
        grouped(document, "new_findings")?,
    ];
    let uncompared = &document["uncompared_findings"];
    let uncompared = [grouped(uncompared, "base")?, grouped(uncompared, "head")?];
    let mut changed = [Groups::default(), Groups::default()];
    if document.get("changed_findings").is_some() {
        for entry in list(document, "changed_findings")? {
            let id = entry["id"]
                .as_str()
                .filter(|id| {
                    overlay::pair_identity(&entry["base"], &entry["head"])
                        .is_some_and(|key| key.id() == *id)
                })
                .context("invalid changed finding ID")?;
            changed[0].add(&entry["base"], None)?;
            changed[1].add(&entry["head"], Some(id))?;
        }
    }
    let mut ambiguous = [Groups::default(), Groups::default()];
    let mut ambiguous_count = 0;
    if document.get("ambiguous_findings").is_some() {
        let entries = list(document, "ambiguous_findings")?;
        ambiguous_count = entries.len();
        for entry in entries {
            for (index, side) in ["base", "head"].into_iter().enumerate() {
                let observations = list(entry, side)?;
                ensure!(!observations.is_empty(), "empty ambiguous finding group");
                for value in observations {
                    ensure!(
                        value["rule"] == overlay::RULE,
                        "invalid ambiguous finding rule"
                    );
                    ambiguous[index].add(value, None)?;
                }
            }
        }
    }

    writeln!(out, "Saved comparison")?;
    let mut gap = shared == 0 || only != [0, 0] || uncompared.iter().any(|group| group.total > 0);
    for (index, side) in ["base", "head"].into_iter().enumerate() {
        let compared = [&directional[index], &changed[index], &ambiguous[index]];
        ensure!(
            shared > 0 || compared.iter().all(|group| group.total == 0),
            "compared findings without shared screens"
        );
        let field = format!("{side}_summary");
        if let Some(stats) = document.get(&field) {
            let checked = count(stats, "pages_checked")?;
            let errors = count(stats, "errors")?;
            let warnings = count(stats, "warnings")?;
            let observed = compared.into_iter().chain([&uncompared[index]]);
            let (observed_errors, observed_warnings) =
                observed.fold((0, 0), |(errors, warnings), groups| {
                    (
                        errors + groups.errors as u64,
                        warnings + groups.warnings() as u64,
                    )
                });
            let counts = [errors, warnings];
            let observed = [observed_errors, observed_warnings];
            ensure!(
                checked > 0
                    && checked >= shared + only[index]
                    && counts
                        .into_iter()
                        .zip(observed)
                        .all(|(total, observed)| total >= observed)
                    && (shared > 0 || counts == observed),
                "inconsistent {side} comparison counters"
            );
            gap |= checked != shared;
            writeln!(
                out,
                "{side}: {checked} checked, {errors} errors, {warnings} warnings"
            )?;
        } else {
            writeln!(out, "{side}: audit totals unavailable")?;
        }
    }
    let coverage_status = if gap { "Coverage gap" } else { "Coverage" };
    writeln!(
        out,
        "{coverage_status}: {shared} shared, {} base only, {} head only",
        only[0], only[1]
    )?;

    let mut limit = GROUP_LIMIT;
    directional[1].write(out, "New", &mut limit)?;
    directional[0].write(out, "Resolved", &mut limit)?;
    changed[1].write(out, "Changed (head severity)", &mut limit)?;
    uncompared[0].write(out, "Uncompared (base)", &mut limit)?;
    uncompared[1].write(out, "Uncompared (head)", &mut limit)?;
    if ambiguous_count > 0 {
        writeln!(
            out,
            "Ambiguous overlays: {ambiguous_count} groups without individual matches",
        )?;
        ambiguous[0].write(out, "Ambiguous (base)", &mut limit)?;
        ambiguous[1].write(out, "Ambiguous (head)", &mut limit)?;
    }
    Ok(())
}

fn saved_id<'a>(value: &Value, id: &'a Value) -> Option<&'a str> {
    let id = id.as_str()?;
    let key = overlay::identity(value)?;
    (id.len() == 64 && key.distinguishable() && key.id() == id).then_some(id)
}

#[derive(Default)]
struct Group {
    count: usize,
    examples: Vec<String>,
}

#[derive(Default)]
struct Groups<'a> {
    rows: BTreeMap<(&'a str, &'a str), Group>,
    total: usize,
    errors: usize,
}

impl<'a> Groups<'a> {
    fn from(entries: impl Iterator<Item = (&'a Value, Option<&'a str>)>) -> Result<Self> {
        let mut groups = Self::default();
        for (value, id) in entries {
            groups.add(value, id)?;
        }
        Ok(groups)
    }

    fn add(&mut self, value: &'a Value, id: Option<&str>) -> Result<()> {
        let (level, rule) = finding(value)?;
        self.total += 1;
        self.errors += usize::from(level == "error");
        let group = self.rows.entry((level, rule)).or_default();
        group.count += 1;
        let mut example = EXAMPLE_FIELDS
            .map(|field| {
                let text = value[field]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .unwrap_or("—");
                display(text, 48)
            })
            .join(" · ");
        if let Some(id) = id.or_else(|| saved_id(value, &value["id"])) {
            write!(example, " · id={id}")?;
        }
        if let Err(index) = group.examples.binary_search(&example)
            && index < EXAMPLE_LIMIT
        {
            group.examples.insert(index, example);
            group.examples.truncate(EXAMPLE_LIMIT);
        }
        Ok(())
    }

    fn warnings(&self) -> usize {
        self.total - self.errors
    }

    fn write(&self, out: &mut String, title: &str, limit: &mut usize) -> Result<()> {
        writeln!(
            out,
            "{title}: {} ({} errors, {} warnings)",
            self.total,
            self.errors,
            self.warnings()
        )?;
        let shown = self.rows.len().min(*limit);
        *limit -= shown;
        for ((level, rule), group) in self.rows.iter().take(shown) {
            writeln!(out, "  {level} {} ×{}", display(rule, 48), group.count)?;
            for example in &group.examples {
                writeln!(out, "    {example}")?;
            }
            let hidden = group.count - group.examples.len();
            if hidden > 0 {
                writeln!(out, "    +{hidden} more occurrences")?;
            }
        }
        if shown < self.rows.len() {
            let hidden: usize = self
                .rows
                .values()
                .skip(shown)
                .map(|group| group.count)
                .sum();
            writeln!(
                out,
                "  +{} groups ({hidden} occurrences)",
                self.rows.len() - shown
            )?;
        }
        Ok(())
    }
}

fn display(value: &str, limit: usize) -> String {
    let mut chars = value.chars();
    let mut bounded: String = chars
        .by_ref()
        .take(limit)
        .flat_map(char::escape_debug)
        .collect();
    if chars.next().is_some() {
        bounded.push('…');
    }
    bounded
}
