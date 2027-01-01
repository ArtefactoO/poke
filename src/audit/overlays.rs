use super::Case;
use crate::overlay::RULE;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

impl Case<'_> {
    pub(super) fn add_context(&self, finding: &mut Value) {
        finding["route_id"] = json!(self.route.id);
        finding["path"] = json!(self.route.path);
        finding["viewport"] = json!(self.viewport);
        finding["theme"] = json!(self.theme);
    }

    pub(super) fn inspect_mutation_overlays(
        &mut self,
        before: &Value,
        after: &Value,
        layout_pages: &[Value],
    ) -> Result<()> {
        let before = before
            .as_array()
            .context("missing initial overlay findings")?;
        let after = after.as_array().context("missing overlay findings")?;
        let added = unseen_overlays(before, after);
        // Include all contexts for any hit with a new occurrence, including unchanged siblings.
        let observed: Vec<_> = if self.has_layout_page(layout_pages) {
            let grew: BTreeSet<_> = added.into_iter().map(hit_key).collect();
            after
                .iter()
                .filter(|finding| grew.contains(&hit_key(finding)))
                .cloned()
                .collect()
        } else {
            added.into_iter().cloned().collect()
        };
        self.inspect_findings(&observed);
        Ok(())
    }

    pub(super) fn merge_chaos_findings(self, findings: &mut Vec<Value>, layout_pages: &[Value]) {
        if self.has_layout_page(layout_pages) {
            merge_complete_overlays(findings, &self.findings);
        } else {
            findings.extend(self.findings);
        }
    }

    fn has_layout_page(&self, pages: &[Value]) -> bool {
        pages.iter().any(|page| {
            page["route_id"] == self.route.id
                && page["viewport"] == self.viewport
                && page["theme"] == self.theme
        })
    }
}

fn hit_key(value: &Value) -> [&str; 5] {
    ["route_id", "viewport", "theme", "selector", "actual"]
        .map(|field| value[field].as_str().unwrap_or_default())
}

fn key(value: &Value, by_context: bool) -> ([&str; 5], &str) {
    let context = if by_context {
        value["control_context"].as_str().unwrap_or_default()
    } else {
        ""
    };
    (hit_key(value), context)
}

// Merge repeated samples while preserving multiplicity within one inspection.
pub(super) fn unseen_overlays<'a>(before: &[Value], after: &'a [Value]) -> Vec<&'a Value> {
    if !after.iter().any(|finding| finding["rule"] == RULE) {
        return after.iter().collect();
    }
    unseen(before.iter(), after.iter(), true)
}

fn unseen<'a, 'b>(
    before: impl Iterator<Item = &'b Value>,
    after: impl IntoIterator<Item = &'a Value>,
    by_context: bool,
) -> Vec<&'a Value> {
    let mut seen = BTreeMap::new();
    for finding in before.filter(|finding| finding["rule"] == RULE) {
        *seen.entry(key(finding, by_context)).or_insert(0) += 1;
    }
    after
        .into_iter()
        .filter(|finding| {
            if finding["rule"] == RULE
                && let Some(count) = seen
                    .get_mut(&key(finding, by_context))
                    .filter(|count| **count > 0)
            {
                *count -= 1;
                return false;
            }
            true
        })
        .collect()
}

fn merge_complete_overlays(layout: &mut Vec<Value>, chaos: &[Value]) {
    if !chaos.iter().any(|finding| finding["rule"] == RULE) {
        layout.extend_from_slice(chaos);
        return;
    }
    let layout_keys: BTreeSet<_> = layout
        .iter()
        .filter(|finding| finding["rule"] == RULE)
        .map(|finding| key(finding, true))
        .collect();
    let chaos_keys: BTreeSet<_> = chaos
        .iter()
        .filter(|finding| finding["rule"] == RULE)
        .map(|finding| key(finding, true))
        .collect();
    let unmatched_layout: Vec<_> = layout
        .iter()
        .enumerate()
        .filter(|(_, finding)| finding["rule"] == RULE && !chaos_keys.contains(&key(finding, true)))
        .collect();
    let (unmatched_chaos, known): (Vec<_>, Vec<_>) = unseen_overlays(layout, chaos)
        .into_iter()
        .partition(|finding| finding["rule"] == RULE && !layout_keys.contains(&key(finding, true)));
    let extra = unseen(
        unmatched_layout.iter().map(|(_, finding)| *finding),
        unmatched_chaos,
        false,
    );
    let extra_hits: BTreeSet<_> = extra.iter().map(|finding| hit_key(finding)).collect();
    // Both samples have unmatched contexts. The excess is known, but its context is not.
    let strip: Vec<_> = unmatched_layout
        .into_iter()
        .filter(|(_, finding)| extra_hits.contains(&hit_key(finding)))
        .map(|(index, finding)| (index, hit_key(finding)))
        .collect();
    let ambiguous_hits: BTreeSet<_> = strip.iter().map(|(_, hit)| *hit).collect();
    let extra: Vec<_> = known
        .into_iter()
        .cloned()
        .chain(extra.into_iter().map(|finding| {
            let mut value = finding.clone();
            if ambiguous_hits.contains(&hit_key(finding)) {
                value.as_object_mut().unwrap().remove("control_context");
            }
            value
        }))
        .collect();
    let strip: Vec<_> = strip.into_iter().map(|(index, _)| index).collect();
    for index in strip {
        layout[index]
            .as_object_mut()
            .unwrap()
            .remove("control_context");
    }
    layout.extend(extra);
}
