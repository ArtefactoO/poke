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

pub(super) fn read(path: &Path, flag: &str) -> Result<Routes> {
    parse(
        &fs::read(path).with_context(|| format!("could not read {flag} file"))?,
        flag,
    )
}

fn parse(input: &[u8], flag: &str) -> Result<Routes> {
    let (Document::Array(entries) | Document::Object { routes: entries }) =
        serde_json::from_slice(input).map_err(|_| {
            anyhow::anyhow!(
                "invalid {flag}: expected an array of routes or an object with a routes array"
            )
        })?;
    let mut routes = Routes::new();
    for (index, entry) in entries.iter().enumerate() {
        let row = index + 1;
        let (method, path) = match entry {
            Entry::Text(text) => text
                .split_once(' ')
                .with_context(|| format!("{flag} entry {row}: expected METHOD /path"))?,
            Entry::Object { method, path } => (method.as_str(), path.as_str()),
        };
        ensure!(
            valid_method(method) && !method.eq_ignore_ascii_case("any"),
            "{flag} entry {row}: invalid HTTP method"
        );
        let path = path.trim();
        ensure!(
            path.starts_with('/') && !path.chars().any(char::is_whitespace),
            "{flag} entry {row}: expected a path starting with / and containing no whitespace"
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
            "--routes-json",
        )
        .unwrap();
        assert_eq!(
            routes,
            Routes::from([("GET".into(), "/api/items/:param".into())])
        );
    }
}
