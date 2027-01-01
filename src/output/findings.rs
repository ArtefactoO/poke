use super::{array, key, label};
use crate::overlay;
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const FINDING_KEYS: [&str; 6] = [
    "route_id", "viewport", "theme", "rule", "selector", "actual",
];

pub(super) fn unmatched_findings<'a>(findings: &[&'a Value], other: &[&Value]) -> Vec<&'a Value> {
    let compared: BTreeSet<_> = other.iter().map(|f| key(f, FINDING_KEYS)).collect();
    findings
        .iter()
        .copied()
        .filter(|f| !compared.contains(&key(f, FINDING_KEYS)))
        .collect()
}

pub(super) struct Changes<'a> {
    pub(super) new: Vec<&'a Value>,
    pub(super) resolved: Vec<&'a Value>,
    pub(super) changed: Vec<Value>,
    pub(super) ambiguous: Vec<Value>,
}

pub(super) fn compare<'a>(base: Vec<&'a Value>, head: Vec<&'a Value>) -> Changes<'a> {
    let mut overlays = BTreeMap::<_, [Vec<_>; 2]>::new();
    let mut collect = |side: usize, findings: Vec<&'a Value>| {
        findings
            .into_iter()
            .filter(|finding| {
                if let Some(key) = overlay::identity(finding) {
                    overlays.entry(key.without_context()).or_default()[side].push((key, *finding));
                    return false;
                }
                true
            })
            .collect::<Vec<_>>()
    };
    let base = collect(0, base);
    let head = collect(1, head);
    let mut changes = Changes {
        new: unmatched_findings(&head, &base),
        resolved: unmatched_findings(&base, &head),
        changed: Vec::new(),
        ambiguous: Vec::new(),
    };
    for sides in overlays.into_values() {
        let mut contexts = BTreeMap::<_, [Vec<_>; 2]>::new();
        let mut remainder = [Vec::new(), Vec::new()];
        for (side, observations) in sides.into_iter().enumerate() {
            for (key, finding) in observations {
                if key.has_context() && key.distinguishable() {
                    contexts.entry(key).or_default()[side].push(finding);
                } else {
                    remainder[side].push(finding);
                }
            }
        }
        for [base, head] in contexts.into_values() {
            if base.len() == 1 && head.len() == 1 {
                changes.compare_overlays(base, head);
            } else {
                remainder[0].extend(base);
                remainder[1].extend(head);
            }
        }
        // A different context can be a renamed wrapper, so match only what both reports confirm.
        let [base, head] = remainder;
        changes.compare_overlays(base, head);
    }
    changes
}

impl<'a> Changes<'a> {
    fn compare_overlays(&mut self, mut base: Vec<&'a Value>, mut head: Vec<&'a Value>) {
        if base.is_empty() {
            self.new.extend(head);
        } else if head.is_empty() {
            self.resolved.extend(base);
        } else if let ([base], [head]) = (base.as_slice(), head.as_slice())
            && let Some(identity) = overlay::pair_identity(base, head)
        {
            if ["actual", "severity", "expected"]
                .iter()
                .any(|field| base[field] != head[field])
            {
                let mut change = json!({"id":identity.id(),"base":base,"head":head});
                if let Some(direction) =
                    overlay::measurement_change(&base["actual"], &head["actual"])
                {
                    change["measurement_change"] = json!(direction);
                }
                self.changed.push(change);
            }
        } else {
            for side in [&mut base, &mut head] {
                side.sort_by_cached_key(|finding| finding.to_string());
            }
            self.ambiguous.push(json!({"base":base,"head":head}));
        }
    }
}

pub(super) fn control_label(finding: &Value) -> String {
    let mut selector = label(&finding["selector"]);
    if let Some(context) = finding["control_context"].as_str() {
        selector.push_str(" in ");
        selector.push_str(&super::escaped(context));
    }
    selector
}

fn write_finding(body: &mut String, finding: &Value) {
    for field in [
        "rule", "severity", "route_id", "viewport", "theme", "selector", "actual",
    ] {
        if field != "rule" {
            body.push_str(" · ");
        }
        if field == "selector" {
            body.push_str(&control_label(finding));
        } else {
            body.push_str(&label(&finding[field]));
        }
    }
}

pub(super) fn write_list(body: &mut String, title: &str, findings: &[&Value]) -> Result<()> {
    write!(body, "<h2>{title} ({})</h2><ul>", findings.len())?;
    for finding in findings {
        body.push_str("<li>");
        write_finding(body, finding);
        body.push_str("</li>");
    }
    body.push_str("</ul>");
    Ok(())
}

pub(super) fn write_overlay_changes(body: &mut String, changes: &Changes<'_>) -> Result<()> {
    write!(
        body,
        "<h2>Changed findings ({})</h2><ul>",
        changes.changed.len()
    )?;
    for change in &changes.changed {
        write!(body, "<li><code>{}</code>", label(&change["id"]))?;
        if let Some(direction) = change["measurement_change"].as_str() {
            write!(body, " · Overlap {}", super::escaped(direction))?;
        }
        let show_expected = change["base"]["expected"] != change["head"]["expected"];
        for (side, title) in [("base", "Base"), ("head", "Head")] {
            let finding = &change[side];
            write!(body, "<br>{title} · ")?;
            write_finding(body, finding);
            if show_expected {
                write!(body, " · Expected {}", label(&finding["expected"]))?;
            }
        }
        body.push_str("</li>");
    }
    body.push_str("</ul>");
    if !changes.ambiguous.is_empty() {
        write!(
            body,
            "<h2>Ambiguous overlay matches ({})</h2><p>Identity fields cannot distinguish individual occurrences. All observations are listed by side.</p>",
            changes.ambiguous.len()
        )?;
        for entry in &changes.ambiguous {
            for (side, title) in [
                ("base", "Ambiguous findings from base"),
                ("head", "Ambiguous findings from head"),
            ] {
                write_list(body, title, &array(entry, side).iter().collect::<Vec<_>>())?;
            }
        }
    }
    Ok(())
}
