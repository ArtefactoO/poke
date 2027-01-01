use crate::{
    adoption::expired_findings,
    browser,
    config::{Config, SharedConfig, read_toml},
    recon::helm_binary,
};
use anyhow::{Result, ensure};
use clap::Args;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{process::Command, time::timeout};

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    chrome: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

async fn version(program: &Path, args: &[&str]) -> Result<String> {
    let output = timeout(
        Duration::from_secs(8),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await??;
    ensure!(output.status.success(), "version command failed");
    let bytes = if output.stdout.is_empty() {
        output.stderr
    } else {
        output.stdout
    };
    let version = String::from_utf8_lossy(&bytes).trim().to_owned();
    ensure!(!version.is_empty(), "version command returned no output");
    Ok(version)
}

fn chrome_version(version: &str) -> bool {
    [
        "Google Chrome for Testing",
        "Google Chrome",
        "Chromium",
        "Chrome for Testing",
        "Chrome",
        "HeadlessChrome",
        "Chromium Headless Shell",
    ]
    .iter()
    .any(|product| {
        let Some(release) = version
            .strip_prefix(product)
            .and_then(|rest| rest.strip_prefix([' ', '/']))
        else {
            return false;
        };
        let number = release.split_ascii_whitespace().next().unwrap_or_default();
        number.contains('.')
            && number
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn helm_version(version: &str) -> bool {
    regex::Regex::new(
        r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
    )
    .unwrap()
    .is_match(version)
}

fn config(path: &Path) -> Result<Value> {
    let (shared, redactions) = SharedConfig::read(path)?;
    let document: toml::Table = read_toml(path)?;
    let ui = document.keys().any(|key| {
        matches!(
            key.as_str(),
            "name"
                | "base_url"
                | "viewports"
                | "themes"
                | "routes"
                | "timeouts"
                | "thresholds"
                | "setup"
                | "extra_inspectors"
        )
    });
    let api = document.contains_key("api");
    ensure!(
        ui || api || shared.contract.is_some(),
        "configuration requires a UI, contract or API section"
    );
    if ui {
        Config::read(path, None)?;
    }
    if api {
        crate::api::validate_config(path)?;
    }
    if let Some(contract) = &shared.contract {
        contract.validate_paths()?;
    }
    let findings = expired_findings(&shared.waivers, OffsetDateTime::now_utc().date());
    let mut check =
        json!({"status": if findings.is_empty() {"ok"} else {"error"}, "findings":findings});
    redactions.apply(&mut check);
    Ok(check)
}

pub async fn run(opts: Options) -> Result<u8> {
    let chrome = match browser::discover(opts.chrome) {
        Ok(path) => {
            let flavor = if browser::is_shell(&path) {
                "chrome-headless-shell"
            } else {
                "chrome"
            };
            match version(&path, &["--version"]).await {
                Ok(version) if chrome_version(&version) => {
                    json!({"status":"ok", "path":path, "flavor":flavor, "version":version})
                }
                _ => {
                    json!({"status":"error", "path":path, "flavor":flavor, "detail":"Expected a Chrome or Chromium version"})
                }
            }
        }
        Err(error) => json!({"status":"error", "detail":format!("{error:#}")}),
    };
    let kubectl = match version(Path::new("kubectl"), &["version", "--client"]).await {
        Ok(version) => json!({"status":"ok", "version":version}),
        Err(_) => json!({"status":"warning", "detail":"kubectl client version unavailable"}),
    };
    let helm = match version(&helm_binary(), &["version", "--short"]).await {
        Ok(version) if helm_version(&version) => json!({"status":"ok", "version":version}),
        _ => json!({"status":"warning", "detail":"helm version unavailable or invalid"}),
    };
    let config = opts.config.as_deref().map(|path| {
        config(path)
            .unwrap_or_else(|error| json!({"status":"error", "detail":format!("{error:#}")}))
    });
    let ok = chrome["status"] == "ok"
        && config
            .as_ref()
            .is_none_or(|result| result["status"] == "ok");
    let report = json!({"chrome":chrome, "kubectl":kubectl, "helm":helm, "config":config, "ok":ok});
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for name in ["chrome", "kubectl", "helm", "config"] {
            let check = &report[name];
            if check.is_null() {
                continue;
            }
            println!("{name} {}", check["status"].as_str().unwrap_or_default());
            for key in ["path", "flavor", "version", "detail"] {
                if let Some(text) = check[key].as_str() {
                    println!("  {text}");
                }
            }
            for finding in check["findings"].as_array().into_iter().flatten() {
                println!("  {}", finding["detail"].as_str().unwrap_or_default());
            }
        }
    }
    Ok(u8::from(!ok))
}
