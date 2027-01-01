use super::Case;
use crate::{cdp::Cdp, config::Config};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;

const INSPECT: &str = r#"(async (source, context) => {
    const callbacks = [];
    window.__pokeExtraInspectors = callbacks;
    const ctx = structuredClone(context);
    let expression;
    try {
        expression = new Function("ctx", "return (\n" + source.trim().replace(/;$/, "") + "\n);");
    } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
    }
    const result = await (expression ? expression(ctx) : eval(source));
    const checks = callbacks.length ? [...callbacks] : [typeof result === "function" ? result : () => result];
    const batches = [];
    for (const check of checks) {
        try {
            const findings = await check(structuredClone(context));
            batches.push(Array.isArray(findings) ? findings : null);
        } catch {
            batches.push(null);
        }
    }
    return batches;
})"#;

#[derive(Deserialize)]
struct Finding {
    rule: String,
    #[serde(default = "error")]
    severity: String,
    #[serde(default = "document")]
    selector: String,
    #[serde(default)]
    rect: Value,
    #[serde(default)]
    actual: String,
    #[serde(default)]
    expected: String,
}

fn error() -> String {
    "error".into()
}

fn document() -> String {
    "document".into()
}

impl Finding {
    fn parse(value: Value) -> Result<Self> {
        ensure!(value.is_object(), "expected a finding object");
        let item: Self = serde_json::from_value(value)?;
        ensure!(
            !item.rule.trim().is_empty()
                && !matches!(
                    item.rule.as_str(),
                    "ignore_expired"
                        | "route_error"
                        | "route_timeout"
                        | "setup_error"
                        | "extra_inspector_error"
                ),
            "invalid or reserved finding rule"
        );
        ensure!(
            matches!(item.severity.as_str(), "error" | "warning"),
            "invalid finding severity"
        );
        ensure!(
            item.rect.is_null() || item.rect.is_object(),
            "invalid finding rectangle"
        );
        Ok(item)
    }
}

impl Case<'_> {
    fn inspector_error(&mut self, index: usize, detail: &str) {
        self.error(
            "extra_inspector_error",
            "document",
            Value::Null,
            format!("extra_inspectors entry {index}: {detail}"),
            "a script returning an array of valid findings",
        );
    }

    pub(super) async fn extra_inspect(&mut self, cdp: &mut Cdp, session: &str, config: &Config) {
        if config.shared.extra_inspectors.is_empty() {
            return;
        }
        let context = json!({
            "routeId": self.route.id, "path": self.route.path,
            "viewport": self.viewport, "theme": self.theme, "thresholds": config.thresholds,
        });
        let redactions = config
            .setup
            .as_ref()
            .map_or_else(Default::default, |setup| setup.redactions());
        for (index, file) in config.shared.extra_inspectors.iter().enumerate() {
            let index = index + 1;
            let Ok(source) = fs::read_to_string(file) else {
                self.inspector_error(index, "could not read JavaScript");
                continue;
            };
            let expression = format!("{INSPECT}({}, {context})", json!(source));
            let Ok(Value::Array(batches)) = cdp.eval(session, &expression).await else {
                self.inspector_error(index, "JavaScript evaluation failed");
                continue;
            };
            for batch in batches {
                let Value::Array(findings) = batch else {
                    self.inspector_error(index, "inspector threw or returned a non-array");
                    continue;
                };
                for (offset, value) in findings.into_iter().enumerate() {
                    match Finding::parse(value) {
                        Ok(mut item) => {
                            redactions.apply_unstructured(&mut item.rect);
                            self.push(json!({
                                "extra_inspector": true, "severity": item.severity,
                                "rule": redactions.text(&item.rule), "selector": item.selector,
                                "rect": item.rect, "actual": item.actual, "expected": item.expected,
                            }));
                        }

                        Err(_) => self
                            .inspector_error(index, &format!("malformed finding {}", offset + 1)),
                    }
                }
            }
        }
    }
}
