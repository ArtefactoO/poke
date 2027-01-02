use anyhow::{Context, Result, bail};
use std::os::unix::process::CommandExt;
use std::{
    env, fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{sync::oneshot, time::timeout};

pub struct Browser {
    child: Child,
    _profile: TempDir,
}

impl Browser {
    pub async fn launch(path: &Path, budget: Duration) -> Result<(Self, String)> {
        // Chrome's Unix socket needs a short profile path.
        let temp_root = if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            env::temp_dir()
        };
        let profile = tempfile::Builder::new()
            .prefix("poke-chrome-")
            .tempdir_in(temp_root)?;
        let mut cmd = Command::new(path);
        cmd.arg(format!("--user-data-dir={}", profile.path().display()));
        if !is_shell(path) {
            cmd.args(["--headless=new", "--disable-field-trial-config"]);
        } else {
            cmd.arg("--disable-gpu");
        }
        let child = cmd
            .args([
                "--remote-debugging-port=0",
                "--remote-debugging-address=127.0.0.1",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-dev-shm-usage",
                "--disable-breakpad",
                "--disable-crash-reporter",
                "about:blank",
            ])
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("launch {}", path.display()))?;
        let mut browser = Self {
            child,
            _profile: profile,
        };
        let stderr = browser
            .child
            .stderr
            .take()
            .context("missing Chromium stderr")?;
        let (sender, receiver) = oneshot::channel();
        std::thread::spawn(move || {
            let mut sender = Some(sender);
            let mut diagnostics = Vec::new();
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(url) = line.trim().strip_prefix("DevTools listening on ") {
                    if let Some(sender) = sender.take() {
                        let _ = sender.send(Ok(url.to_owned()));
                    }
                } else if sender.is_some() && diagnostics.len() < 8 {
                    diagnostics.push(line);
                }
            }
            if let Some(sender) = sender {
                let _ = sender.send(Err(diagnostics.join("\n")));
            }
        });
        let endpoint = timeout(budget, receiver)
            .await
            .context("Chromium startup timed out")??
            .map_err(|stderr| anyhow::anyhow!("Chrome exited before CDP startup: {stderr}"))?;
        Ok((browser, endpoint))
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // Each run starts its own group so a crashed browser cannot strand renderers.
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

pub fn is_shell(path: &Path) -> bool {
    path.to_string_lossy().contains("headless-shell")
}

pub fn discover(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let path = select(explicit)?;
    fs::canonicalize(&path).with_context(|| format!("Chrome path {}", path.display()))
}

pub fn select(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let path = explicit.or_else(|| {
        ["POKE_CHROME", "CHROME_BIN", "CHROME"]
            .into_iter()
            .filter_map(env::var_os)
            .find(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    if let Some(path) = path {
        return Ok(path);
    }
    let mut candidates = Vec::new();
    if let Some(home) = env::var_os("HOME") {
        let home = PathBuf::from(home);
        for cache in [
            home.join("Library/Caches/ms-playwright"),
            home.join(".cache/ms-playwright"),
        ] {
            if let Ok(entries) = fs::read_dir(cache) {
                let mut entries: Vec<_> = entries.flatten().collect();
                entries.sort_by_key(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    let revision = name
                        .rsplit('-')
                        .next()
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or_default();
                    (name.starts_with("chromium-"), revision)
                });
                for entry in entries.into_iter().rev() {
                    for binary in [
                        "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                        "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                        "chrome-linux64/chrome",
                        "chrome-linux/chrome",
                        "chrome-headless-shell-mac-arm64/chrome-headless-shell",
                        "chrome-headless-shell-mac-x64/chrome-headless-shell",
                        "chrome-headless-shell-linux64/chrome-headless-shell",
                    ] {
                        candidates.push(entry.path().join(binary));
                    }
                }
            }
        }
    }
    candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
    candidates.push(
        "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
            .into(),
    );
    if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path) {
            for binary in [
                "google-chrome-for-testing",
                "google-chrome",
                "chromium",
                "chrome-headless-shell",
            ] {
                candidates.push(dir.join(binary));
            }
        }
    }
    for path in candidates {
        if path.is_file() {
            return Ok(path);
        }
    }
    bail!("Chromium not found; pass --chrome")
}
