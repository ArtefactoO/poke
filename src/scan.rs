use crate::{map, output};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::ErrorKind,
    path::{Path, PathBuf},
};

const MAP_FILES: [&str; 2] = ["uimap.json", "UIMAP.md"];
const SCAN_FILES: [&str; 3] = ["report.json", "sheet.html", "uimap.svg"];

pub fn map_report(input: &Path, out: &Path, svg: Option<&Path>) -> Result<()> {
    let (path, report) = output::read_complete_report(input)?;
    validate(&report)?;

    let source = path.canonicalize()?;
    let input = destination(&path)?;
    let mut outputs = Vec::new();
    for target in MAP_FILES
        .map(|name| out.join(name))
        .iter()
        .map(PathBuf::as_path)
        .chain(svg)
    {
        let target = destination(target)?;
        ensure!(
            [source.as_path(), input.as_path()]
                .into_iter()
                .all(|report| {
                    let parent = report.parent().expect("absolute report path");
                    !same_path(&target, report)
                        && !same_path(&target, &parent.join("sheet.html"))
                        && !inside(&target, &parent.join("screenshots"))
                }),
            "map output overlaps its input report or its screenshots or sheet"
        );
        add_output(&mut outputs, target)?;
    }
    let _lock = lock_output(out)?;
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

// Resolve existing ancestors so alternate spellings of a destination cannot bypass collision checks.
fn resolve(path: &Path) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let parent = path.parent().context("missing output parent")?;
            Ok(resolve(parent)?.join(path.file_name().context("invalid output path")?))
        }
        Err(error) => Err(error.into()),
    }
}

fn destination(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let name = path.file_name().context("invalid output filename")?;
    let result = resolve(path.parent().context("missing output parent")?)?.join(name);
    ensure!(
        !result.is_dir(),
        "output is a directory: {}",
        result.display()
    );
    Ok(result)
}

// Managed filenames are ASCII. Reject case aliases on case-insensitive volumes as well.
fn same_path(left: &Path, right: &Path) -> bool {
    left.as_os_str()
        .as_encoded_bytes()
        .eq_ignore_ascii_case(right.as_os_str().as_encoded_bytes())
}

fn inside(path: &Path, directory: &Path) -> bool {
    path.ancestors().any(|parent| same_path(parent, directory))
}

fn add_output(outputs: &mut Vec<PathBuf>, path: PathBuf) -> Result<()> {
    ensure!(
        !outputs.iter().any(|output| same_path(output, &path)),
        "output paths overlap"
    );
    outputs.push(path);
    Ok(())
}

fn lock_output(out: &Path) -> Result<File> {
    fs::create_dir_all(out)?;
    let dir = File::open(out)?;
    dir.try_lock()
        .with_context(|| format!("lock output directory {}", out.display()))?;
    Ok(dir)
}

pub fn prepare(
    out: &Path,
    input: &Path,
    svg: Option<&Path>,
    codequality: Option<&Path>,
) -> Result<File> {
    let root = resolve(&std::path::absolute(out)?)?;
    let screenshots = root.join("screenshots");
    ensure!(
        !screenshots.is_symlink(),
        "scan screenshots directory must not be a symlink"
    );
    let source = input.canonicalize()?;
    let input = destination(input)?;
    let mut outputs = Vec::new();
    let svg = svg.map(destination).transpose()?;
    for target in SCAN_FILES
        .into_iter()
        .chain(MAP_FILES)
        .map(|name| destination(&out.join(name)))
        .chain(
            svg.iter()
                .filter(|path| **path != root.join("uimap.svg"))
                .cloned()
                .map(Ok),
        )
        .chain(codequality.map(destination))
    {
        let target = target?;
        ensure!(
            !same_path(&target, &source)
                && !same_path(&target, &input)
                && !inside(&target, &screenshots),
            "scan output overlaps its configuration or screenshots"
        );
        add_output(&mut outputs, target)?;
    }
    let lock = lock_output(out)?;
    for target in outputs {
        match fs::remove_file(&target) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("retire {}", target.display()));
            }
        }
    }
    Ok(lock)
}
