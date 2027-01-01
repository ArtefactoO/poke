use super::Options;
use crate::config::Redactions;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    env,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{process::Command, time::timeout};

pub fn helm_binary() -> PathBuf {
    env::var_os("POKE_HELM").map_or_else(|| PathBuf::from("helm"), PathBuf::from)
}

pub(super) async fn render(chart: &Path, opts: &Options) -> Result<Vec<u8>> {
    ensure!(
        chart.is_dir() && chart.join("Chart.yaml").is_file(),
        "recon --chart requires a directory containing Chart.yaml"
    );
    for path in &opts.values {
        ensure!(path.is_file(), "recon --values requires an existing file");
    }
    ensure!(
        !opts.release_name.starts_with('-'),
        "invalid Helm release name"
    );
    let mut cmd = Command::new(helm_binary());
    cmd.kill_on_drop(true)
        .arg("template")
        .arg(&opts.release_name)
        .arg(std::path::absolute(chart)?);
    if let Some(namespace) = &opts.namespace {
        ensure!(!namespace.is_empty(), "recon requires a nonempty namespace");
        cmd.arg("--namespace").arg(namespace);
    }
    for path in &opts.values {
        cmd.arg("-f").arg(std::path::absolute(path)?);
    }
    for entry in &opts.set {
        ensure!(
            entry
                .split_once('=')
                .is_some_and(|(key, _)| !key.is_empty()),
            "recon --set requires key=value"
        );
        cmd.arg("--set").arg(entry);
    }
    let output = timeout(Duration::from_secs(30), cmd.output())
        .await
        .context("helm template timed out after 30 seconds")?
        .map_err(|_| anyhow::anyhow!("could not execute helm (check PATH or POKE_HELM)"))?;
    // Helm diagnostics can contain CLI overrides and arbitrary rendered values.
    ensure!(
        output.status.success(),
        "helm template failed ({}). Helm diagnostics withheld",
        output.status
    );
    Ok(output.stdout)
}

pub(super) fn set_redactions(entries: &[String]) -> Redactions {
    let mut secrets = Redactions::default();
    for entry in entries {
        if let Some((_, raw)) = entry.split_once('=') {
            secrets.insert(raw);
        }
        let mut chars = entry.chars();
        skip_key(&mut chars);
        let mut value = String::new();
        let mut list = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => value.extend(chars.next()),
                '{' if value.is_empty() => list = true,
                '}' if list => list = false,
                ',' => {
                    secrets.insert(&value);
                    value.clear();
                    if !list {
                        skip_key(&mut chars);
                    }
                }
                _ => value.push(ch),
            }
        }
        secrets.insert(&value);
    }
    secrets
}

fn skip_key(chars: &mut std::str::Chars<'_>) {
    while let Some(ch) = chars.next() {
        match ch {
            '=' => break,
            '\\' => {
                chars.next();
            }
            _ => {}
        }
    }
}

pub(super) fn redact_report(report: &mut Value, redactions: &Redactions) {
    let mut classes = report["ingress_classes"].take();
    let mut counts = report["ingress_summary"]["classes_used"].take();
    redactions.apply(report);
    redactions.apply_unstructured(&mut classes);
    redactions.apply_unstructured(&mut counts);
    report["ingress_classes"] = classes;
    report["ingress_summary"]["classes_used"] = counts;
    // Namespace keys are dynamic. Policy values have fixed fields, already visited above.
    redactions.redact_keys(&mut report["network_policies"]["by_namespace"]);
    for item in report["external_secrets"]["items"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        if let Some(kind) = item["secret_store_ref"].get_mut("kind") {
            redactions.apply_unstructured(kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_values_from_compound_helm_overrides() {
        let redactions =
            set_redactions(&[r"one=alpha\,beta,two={gamma,delta},escaped\=key=epsilon".into()]);
        assert_eq!(
            redactions.text("alpha,beta gamma delta epsilon"),
            "[REDACTED] [REDACTED] [REDACTED] [REDACTED]"
        );
    }
}
