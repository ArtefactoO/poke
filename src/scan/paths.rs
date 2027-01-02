use crate::config::Config;
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const MAP_FILES: [&str; 2] = ["uimap.json", "UIMAP.md"];
const SCAN_FILES: [&str; 3] = ["report.json", "sheet.html", "uimap.svg"];

struct FilePath {
    path: PathBuf,
    resolved: PathBuf,
    identity: Option<(u64, u64)>,
}

impl FilePath {
    fn new(path: &Path) -> Result<Self> {
        let absolute = std::path::absolute(path)?;
        let name = absolute.file_name().context("invalid file name")?;
        let path = resolve(parent(&absolute))?.join(name);
        let resolved = resolve(&path)?;
        let identity = match fs::metadata(&resolved) {
            Ok(meta) => Some(identity(&meta)),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            path,
            resolved,
            identity,
        })
    }

    fn aliases(&self, other: &Self) -> bool {
        (self.identity.is_some() && self.identity == other.identity)
            || [&self.path, &self.resolved].into_iter().any(|a| {
                [&other.path, &other.resolved]
                    .into_iter()
                    .any(|b| same_path(a, b))
            })
    }

    fn inside(&self, dir: &Path) -> bool {
        [&self.path, &self.resolved]
            .into_iter()
            .any(|path| path.ancestors().any(|p| same_path(p, dir)))
    }
}

fn parent(path: &Path) -> &Path {
    path.parent().expect("absolute file path")
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

// Resolve missing suffixes and dangling symlinks before comparing paths.
fn resolve(path: &Path) -> Result<PathBuf> {
    resolve_links(path, 40)
}

fn resolve_links(path: &Path, remaining_links: u8) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let parent = path.parent().context("missing output parent")?;
            if let Ok(link) = fs::read_link(path) {
                ensure!(
                    remaining_links > 0,
                    "too many symbolic links: {}",
                    path.display()
                );
                return resolve_links(&parent.join(link), remaining_links - 1);
            }
            Ok(resolve_links(parent, remaining_links)?
                .join(path.file_name().context("invalid output path")?))
        }
        Err(error) => Err(error).with_context(|| format!("resolve {}", path.display())),
    }
}

// Managed filenames are ASCII. Reject case aliases on case-insensitive volumes as well.
fn same_path(left: &Path, right: &Path) -> bool {
    left.as_os_str()
        .as_encoded_bytes()
        .eq_ignore_ascii_case(right.as_os_str().as_encoded_bytes())
}

fn in_screenshot_generation(path: &Path) -> bool {
    path.ancestors().any(|entry| {
        entry
            .file_name()
            .and_then(|name| name.as_encoded_bytes().get(..b"scan-".len()))
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"scan-"))
            && entry
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name.eq_ignore_ascii_case("screenshots"))
    })
}

fn output(paths: &mut Vec<FilePath>, path: &Path) -> Result<()> {
    let path = FilePath::new(path)?;
    ensure!(
        !in_screenshot_generation(&path.path) && !in_screenshot_generation(&path.resolved),
        "output is inside a scan screenshot generation: {}",
        path.path.display()
    );
    ensure!(
        !path.path.is_dir(),
        "output is a directory: {}",
        path.path.display()
    );
    ensure!(
        !paths.iter().any(|known| known.aliases(&path)),
        "output paths overlap"
    );
    paths.push(path);
    Ok(())
}

fn lock(outputs: &[FilePath], source: Option<&FilePath>) -> Result<Vec<File>> {
    let mut dirs = BTreeMap::new();
    for (file, write) in outputs
        .iter()
        .map(|file| (file, true))
        .chain(source.map(|file| (file, false)))
    {
        for p in [&file.path, &file.resolved] {
            let p = parent(p);
            if write && p == parent(&file.path) {
                fs::create_dir_all(p)?;
            }
            if write && p != parent(&file.path) && !p.try_exists()? {
                continue;
            }
            let dir = File::open(p)?;
            let entry = dirs
                .entry(identity(&dir.metadata()?))
                .or_insert_with(|| (dir, p, false));
            entry.2 |= write;
        }
    }
    dirs.into_values()
        .map(|(dir, path, write)| {
            let result = if write {
                dir.try_lock()
            } else {
                dir.try_lock_shared()
            };
            result.with_context(|| format!("lock artifact directory {}", path.display()))?;
            Ok(dir)
        })
        .collect()
}

pub(super) fn prepare_map(input: &Path, out: &Path, svg: Option<&Path>) -> Result<Vec<File>> {
    let source = FilePath::new(input)?;
    let mut outputs = Vec::new();
    for target in MAP_FILES
        .map(|name| out.join(name))
        .iter()
        .map(PathBuf::as_path)
        .chain(svg)
    {
        output(&mut outputs, target)?;
    }
    for target in &outputs {
        ensure!(
            !target.aliases(&source)
                && [&source.path, &source.resolved].into_iter().all(|report| {
                    !target.inside(&parent(report).join("screenshots"))
                        && !same_path(&target.path, &parent(report).join("sheet.html"))
                        && !same_path(&target.resolved, &parent(report).join("sheet.html"))
                }),
            "map output overlaps its input report or its screenshots or sheet"
        );
    }
    lock(&outputs, Some(&source))
}

pub fn prepare(
    out: &Path,
    input: &Path,
    config: &Config,
    chrome: Option<&Path>,
    svg: Option<&Path>,
    codequality: Option<&Path>,
) -> Result<Vec<File>> {
    let root = resolve(&std::path::absolute(out)?)?;
    let screenshots = root.join("screenshots");
    ensure!(
        !screenshots.is_symlink(),
        "scan screenshots directory must not be a symlink"
    );
    let dist_dir = &config.thresholds.dist_dir;
    let dist = (!dist_dir.as_os_str().is_empty())
        .then(|| resolve(&std::path::absolute(dist_dir)?))
        .transpose()?;
    ensure!(
        !dist
            .as_ref()
            .is_some_and(|dist| screenshots.starts_with(dist)),
        "scan screenshots overlap its distribution directory"
    );
    let executable = std::env::current_exe()?;
    let inputs = [input, executable.as_path()]
        .into_iter()
        .chain(config.shared.extra_inspectors.iter().map(PathBuf::as_path))
        .chain(chrome)
        .map(FilePath::new)
        .collect::<Result<Vec<_>>>()?;
    let mut outputs = Vec::new();
    for name in SCAN_FILES.into_iter().chain(MAP_FILES) {
        output(&mut outputs, &root.join(name))?;
    }
    let svg = svg.map(FilePath::new).transpose()?;
    if let Some(path) = codequality {
        output(&mut outputs, path)?;
    }
    let retire = outputs.len();
    if let Some(svg) = svg
        && svg.path != root.join("uimap.svg")
    {
        output(&mut outputs, &svg.path)?;
    }
    for target in &outputs {
        ensure!(
            !inputs.iter().any(|input| target.aliases(input))
                && !target.inside(&screenshots)
                && !dist.as_ref().is_some_and(|dist| target.inside(dist)),
            "scan output overlaps an input or its screenshots"
        );
    }
    let locks = lock(&outputs, None)?;
    for target in &outputs[..retire] {
        match fs::remove_file(&target.path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("retire {}", target.path.display()));
            }
        }
    }
    Ok(locks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn reserves_screenshot_generations_for_captures() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for path in [
            "previous/screenshots/scan-fixture/map.svg",
            "previous/screenshots/scan-fixture/screenshots/quality.json",
        ] {
            assert!(output(&mut Vec::new(), &root.join(path)).is_err(), "{path}");
        }
        for path in ["external/map.svg", "external/quality.json"] {
            assert!(output(&mut Vec::new(), &root.join(path)).is_ok(), "{path}");
        }
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }

    #[test]
    fn rejects_output_aliases_to_inputs_before_retirement() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let out = root.join("out");
        fs::create_dir(&out).unwrap();
        let inspector = root.join("check.js");
        let alias = root.join("alias");
        let report = out.join("report.json");
        let config_path = root.join("poke.toml");
        fs::write(&report, "previous report").unwrap();
        fs::write(&inspector, "() => []").unwrap();
        fs::write(
            &config_path,
            r#"name = "fixture"
base_url = "http://127.0.0.1"
extra_inspectors = ["check.js"]
"#,
        )
        .unwrap();
        let config = Config::read(&config_path, None).unwrap();
        fs::hard_link(&inspector, &alias).unwrap();
        assert!(prepare(&out, &config_path, &config, None, Some(&alias), None).is_err());
        assert_eq!(fs::read_to_string(&alias).unwrap(), "() => []");
        assert_eq!(fs::read_to_string(&report).unwrap(), "previous report");

        fs::remove_file(&alias).unwrap();
        symlink(&inspector, &alias).unwrap();
        assert!(prepare(&out, &config_path, &config, None, None, Some(&alias)).is_err());
        assert!(alias.is_symlink());
        assert_eq!(fs::read_to_string(&report).unwrap(), "previous report");
    }

    #[test]
    fn locks_all_output_directories_and_shares_report_input() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let input = FilePath::new(&root.join("input/report.json")).unwrap();
        let output = FilePath::new(&root.join("out/uimap.json")).unwrap();
        let external = FilePath::new(&root.join("external/uimap.svg")).unwrap();
        fs::create_dir(parent(&input.path)).unwrap();

        let locks = lock(&[output, external], Some(&input)).unwrap();
        let same_report = lock(&[], Some(&input)).unwrap();
        assert!(lock(&[input], None).is_err());
        assert!(
            lock(
                &[FilePath::new(&root.join("external/quality.json")).unwrap()],
                None
            )
            .is_err()
        );
        assert!(
            lock(
                &[FilePath::new(&root.join("separate/map.svg")).unwrap()],
                None
            )
            .is_ok()
        );

        drop((locks, same_report));
        assert!(
            lock(
                &[FilePath::new(&root.join("external/quality.json")).unwrap()],
                None
            )
            .is_ok()
        );
    }
}
