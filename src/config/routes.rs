use super::Route;
use anyhow::{Result, ensure};
use std::collections::HashSet;
use url::Url;

pub(super) fn validate(routes: &[Route], base: &Url) -> Result<()> {
    let mut seen = HashSet::new();
    for route in routes {
        ensure!(
            !route.id.is_empty()
                && route
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
            "invalid route ID: {}",
            route.id
        );
        ensure!(seen.insert(&route.id), "duplicate route ID: {}", route.id);
        if let Some(revert) = &route.savebar_revert_trigger {
            ensure!(
                !revert.trim().is_empty(),
                "route {}: savebar_revert_trigger must be a nonempty CSS selector",
                route.id
            );
            ensure!(
                route
                    .savebar_trigger
                    .as_ref()
                    .is_some_and(|trigger| !trigger.trim().is_empty()),
                "route {}: savebar_revert_trigger requires a nonempty savebar_trigger",
                route.id
            );
            ensure!(
                !route.escape_after_dirty,
                "route {}: savebar_revert_trigger cannot be combined with escape_after_dirty",
                route.id
            );
        }
        ensure!(
            route.path.starts_with('/')
                && !route.path.starts_with("//")
                && base
                    .join(&route.path)
                    .is_ok_and(|url| url.origin() == base.origin()),
            "route path must start with a single slash"
        );
    }
    Ok(())
}
