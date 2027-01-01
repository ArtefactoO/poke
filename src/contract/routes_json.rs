use super::{Routes, add, valid_method};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Deserialize)]
#[serde(untagged)]
enum Document {
    Array(Vec<Entry>),
    Object { routes: Vec<Entry> },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Entry {
    Text(String),
    Object { method: String, path: String },
}

pub(super) fn read(path: &Path) -> Result<Routes> {
    parse(&fs::read(path).context("could not read --routes-json file")?)
}

fn parse(input: &[u8]) -> Result<Routes> {
    let (Document::Array(entries) | Document::Object { routes: entries }) = serde_json::from_slice(
        input,
    )
    .map_err(|_| {
        anyhow::anyhow!(
            "invalid --routes-json: expected an array of routes or an object with a routes array"
        )
    })?;
    let mut routes = Routes::new();
    for (index, entry) in entries.iter().enumerate() {
        let row = index + 1;
        let (method, path) = match entry {
            Entry::Text(text) => text
                .split_once(' ')
                .with_context(|| format!("--routes-json entry {row}: expected METHOD /path"))?,
            Entry::Object { method, path } => (method.as_str(), path.as_str()),
        };
        ensure!(
            valid_method(method) && !method.eq_ignore_ascii_case("any"),
            "--routes-json entry {row}: invalid HTTP method"
        );
        let path = path.trim();
        ensure!(
            path.starts_with('/') && !path.chars().any(char::is_whitespace),
            "--routes-json entry {row}: expected a path starting with / and containing no whitespace"
        );
        add(&mut routes, method, path);
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_deduplicates_mixed_routes() {
        let routes = parse(
            br#"{"routes":["get /api/items/{id}/",
            {"method":"GET","path":"/api/items/:name?full=1"}]}"#,
        )
        .unwrap();
        assert_eq!(
            routes,
            Routes::from([("GET".into(), "/api/items/:param".into())])
        );
    }
}
