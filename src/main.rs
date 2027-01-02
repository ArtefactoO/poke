mod adoption;
mod api;
mod audit;
mod backend;
mod baseline;
mod browser;
mod cdp;
mod config;
mod contract;
mod doctor;
mod map;
mod output;
mod overlay;
mod recon;
mod scan;
mod setup;
mod summary;

use anyhow::{Result, bail, ensure};
use audit::Mode;
use clap::{Args, Parser, Subcommand};
use config::Config;
use std::{path::PathBuf, process::ExitCode};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(version, about = "Browser, API contract, HTTP and Kubernetes audits")]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    Contract(contract::Options),
    Doctor(doctor::Options),
    Api(api::Options),
    Recon(recon::Options),
    Layout {
        #[command(flatten)]
        ci: adoption::CiOptions,
        #[command(flatten)]
        flags: BrowserFlags,
        #[arg(long)]
        no_axe: bool,
    },
    Chaos {
        #[command(flatten)]
        ci: adoption::CiOptions,
        #[command(flatten)]
        flags: BrowserFlags,
    },
    Run {
        #[command(flatten)]
        ci: adoption::CiOptions,
        #[command(flatten)]
        flags: BrowserFlags,
        #[arg(long)]
        no_axe: bool,
    },
    /// Run the full browser audit and record a UI map from the same visits
    Scan {
        #[command(flatten)]
        ci: adoption::CiOptions,
        #[command(flatten)]
        flags: BrowserFlags,
        #[arg(long)]
        no_axe: bool,
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    /// Summarize a saved browser report or report comparison
    Summary {
        #[arg(long)]
        report: PathBuf,
    },
    Sheet {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Map {
        #[arg(long, required_unless_present = "report", conflicts_with = "report")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["chrome", "base_url", "timeout_ms"])]
        report: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        browser: BrowserOptions,
        #[arg(long)]
        svg: Option<PathBuf>,
    },
    Init {
        #[arg(long)]
        url: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        chrome: Option<PathBuf>,
    },
    Explore {
        #[arg(long)]
        url: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 12)]
        max_routes: usize,
        #[arg(long)]
        chrome: Option<PathBuf>,
    },
    Baseline {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Diff {
        #[arg(
            long,
            conflicts_with = "baseline",
            required_unless_present = "baseline"
        )]
        base: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        head: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct BrowserFlags {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    browser: BrowserOptions,
}

#[derive(Args)]
struct BrowserOptions {
    #[arg(long)]
    chrome: Option<PathBuf>,
    #[arg(long)]
    base_url: Option<String>,
    #[arg(long, help = "Maximum browser run duration in milliseconds")]
    timeout_ms: Option<u64>,
}

async fn execute(cli: Cli) -> Result<u8> {
    let (flags, mode, svg, ci) = match cli.command {
        Operation::Doctor(opts) => return doctor::run(opts).await,
        Operation::Contract(opts) => return contract::run(opts),
        Operation::Api(opts) => return api::run(opts).await,
        Operation::Recon(opts) => return recon::run(opts).await,
        Operation::Layout { flags, no_axe, ci } => (
            flags,
            Mode::Audit {
                layout: true,
                chaos: false,
                no_axe,
                collect_nav: false,
            },
            None,
            ci,
        ),
        Operation::Chaos { flags, ci } => (
            flags,
            Mode::Audit {
                layout: false,
                chaos: true,
                no_axe: true,
                collect_nav: false,
            },
            None,
            ci,
        ),
        Operation::Run { flags, no_axe, ci } => (
            flags,
            Mode::Audit {
                layout: true,
                chaos: true,
                no_axe,
                collect_nav: false,
            },
            None,
            ci,
        ),
        Operation::Scan {
            flags,
            no_axe,
            svg,
            ci,
        } => (
            flags,
            Mode::Audit {
                layout: true,
                chaos: true,
                no_axe,
                collect_nav: true,
            },
            svg,
            ci,
        ),
        Operation::Map {
            config,
            report,
            out,
            browser,
            svg,
        } => {
            if let Some(report) = report {
                scan::map_report(&report, &out, svg.as_deref())?;
                return Ok(0);
            }
            let svg = svg.or_else(|| Some(out.join("uimap.svg")));
            let flags = BrowserFlags {
                config: config.expect("clap requires --config"),
                out,
                browser,
            };
            (flags, Mode::Map, svg, Default::default())
        }
        Operation::Summary { report } => {
            summary::run(&report)?;
            return Ok(0);
        }
        Operation::Sheet { report, out } => {
            let (path, report) = output::read_report(&report)?;
            output::write_sheet(&report, &path, &out)?;
            return Ok(result_code(&report, false));
        }
        Operation::Diff {
            base,
            baseline,
            head,
            out,
        } => {
            let changes = match (base, baseline) {
                (Some(base), None) => output::diff(&base, &head, &out)?,
                (None, Some(baseline)) => baseline::diff(&baseline, &head, &out)?,
                _ => bail!("supply exactly one of --base or --baseline"),
            };
            return Ok(u8::from(changes));
        }
        Operation::Baseline { report, out } => {
            baseline::export(&report, &out)?;
            return Ok(0);
        }
        Operation::Init { url, out, chrome } => {
            let mut config = Config::for_url(url)?;
            config.viewports.truncate(1);
            let dir = out
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            let (report, fatal) =
                audit::run(&config, dir, chrome, Mode::Init, config.timeouts.max_run_ms).await?;
            if !fatal {
                map::write_init(&config, &report, &out)?;
            }
            return Ok(result_code(&report, fatal));
        }
        Operation::Explore {
            url,
            out,
            config,
            max_routes,
            chrome,
        } => {
            ensure!(max_routes > 0, "max-routes must be greater than zero");
            let mut config = if let Some(path) = config {
                Config::read(&path, Some(url))?
            } else {
                Config::for_url(url)?
            };
            config.viewports = vec!["1440x900".into()];
            config.themes = vec!["dark".into()];
            let max_run_ms = config.timeouts.max_run_ms;
            let (report, fatal) = audit::run(
                &config,
                &out,
                chrome,
                Mode::Explore { max_routes },
                max_run_ms,
            )
            .await?;
            return Ok(result_code(&report, fatal));
        }
    };
    let config = Config::read(&flags.config, flags.browser.base_url)?;
    if !matches!(mode, Mode::Map) {
        ensure!(!config.routes.is_empty(), "routes must be nonempty");
    }
    let max_run_ms = flags
        .browser
        .timeout_ms
        .unwrap_or(config.timeouts.max_run_ms);
    ensure!(max_run_ms > 0, "run timeout must be greater than zero");
    let combined = mode.collects_scan_navigation();
    let (chrome, _locks) = if combined {
        let chrome = browser::select(flags.browser.chrome);
        let locks = scan::prepare(
            &flags.out,
            &flags.config,
            &config,
            chrome.as_deref().ok(),
            svg.as_deref(),
            ci.gitlab_codequality.as_deref(),
        )?;
        (Some(chrome?), locks)
    } else {
        (flags.browser.chrome, Vec::new())
    };
    let (report, fatal) = audit::run(&config, &flags.out, chrome, mode, max_run_ms).await?;
    if combined && !fatal {
        scan::validate(&report)?;
    }
    if matches!(mode, Mode::Map) || (combined && !fatal) {
        map::write_map(&report, &flags.out, svg.as_deref())?;
    }
    let redactions = config
        .setup
        .as_ref()
        .map_or_else(Default::default, |setup| setup.redactions());
    ci.emit(&report["findings"], Some(&flags.config), &redactions)?;
    Ok(result_code(&report, fatal))
}

fn result_code(report: &serde_json::Value, fatal: bool) -> u8 {
    if fatal {
        2
    } else {
        u8::from(report["summary"]["errors"].as_u64().unwrap_or_default() > 0)
    }
}

async fn interruptible(cli: Cli) -> Result<u8> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = execute(cli) => result,
        _ = interrupt.recv() => bail!("interrupted by SIGINT"),
        _ = terminate.recv() => bail!("interrupted by SIGTERM"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match interruptible(Cli::parse()).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("poke: {error:#}");
            ExitCode::from(2)
        }
    }
}
