use crate::config::REDACTED;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) const RULE: &str = "overlay_occlusion";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Identity<'a> {
    screen_and_control: [&'a str; 4],
    owner: Option<&'a str>,
    context: Option<&'a str>,
}

impl Identity<'_> {
    pub(crate) fn id(self) -> String {
        match self.context {
            Some(context) => {
                fingerprint(&json!([RULE, self.screen_and_control, self.owner, context]))
            }
            None => fingerprint(&json!([RULE, self.screen_and_control, self.owner])),
        }
    }

    pub(crate) fn without_context(self) -> Self {
        Self {
            context: None,
            ..self
        }
    }

    pub(crate) fn has_context(self) -> bool {
        self.context.is_some_and(usable)
    }
}

pub(crate) fn fingerprint(value: &Value) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, value.to_string().as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn identity(finding: &Value) -> Option<Identity<'_>> {
    if finding["rule"] != RULE {
        return None;
    }
    let screen_and_control = ["route_id", "viewport", "theme", "selector"]
        .map(|field| finding[field].as_str().unwrap_or_default());
    let owner = owner(&finding["actual"]);
    Some(Identity {
        screen_and_control,
        owner,
        context: finding["control_context"].as_str(),
    })
}

pub(crate) fn pair_identity<'a>(base: &'a Value, head: &'a Value) -> Option<Identity<'a>> {
    let (mut base, mut head) = (identity(base)?, identity(head)?);
    if !base.distinguishable() || !head.distinguishable() {
        return None;
    }
    if base.context.is_none() || head.context.is_none() {
        base = base.without_context();
        head = head.without_context();
    }
    (base == head).then_some(base)
}

fn owner(actual: &Value) -> Option<&str> {
    let (_, owner) = actual
        .as_str()?
        .strip_prefix("center (")?
        .split_once(") occluded by floating ")?;
    (!owner.is_empty()).then_some(owner)
}

fn pixels(actual: &Value) -> Option<f64> {
    let number = match actual.as_str() {
        Some(text) => text.strip_suffix("px")?.parse().ok()?,
        None => actual.as_f64()?,
    };
    (number.is_finite() && number >= 0.0).then_some(number)
}

pub(crate) fn measurement_change(base: &Value, head: &Value) -> Option<&'static str> {
    match pixels(head)?.partial_cmp(&pixels(base)?)? {
        std::cmp::Ordering::Less => Some("decreased"),
        std::cmp::Ordering::Greater => Some("increased"),
        std::cmp::Ordering::Equal => None,
    }
}

pub(crate) fn assign_ids(findings: &mut [Value]) {
    let mut counts = BTreeMap::new();
    for key in findings.iter().filter_map(identity) {
        *counts.entry(key).or_insert(0) += 1;
    }
    let ids: Vec<_> = findings
        .iter()
        .map(|finding| {
            let key = identity(finding)?;
            (counts[&key] == 1 && key.distinguishable()).then(|| key.id())
        })
        .collect();
    for (finding, id) in findings.iter_mut().zip(ids) {
        if let Some(id) = id {
            finding["id"] = json!(id);
        }
    }
}

impl Identity<'_> {
    pub(crate) fn distinguishable(self) -> bool {
        self.screen_and_control
            .into_iter()
            .chain(self.owner)
            .chain(self.context)
            .all(usable)
    }
}

fn usable(part: &str) -> bool {
    !part.is_empty() && !part.contains(REDACTED)
}
