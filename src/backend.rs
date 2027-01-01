use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn source_files(path: &Path) -> Result<Vec<PathBuf>> {
    fn walk(path: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_file() {
                files.push(entry.path());
            } else if kind.is_dir()
                && !matches!(
                    entry.file_name().to_str(),
                    Some(".git" | "node_modules" | "vendor" | "target")
                )
            {
                walk(&entry.path(), files)?;
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_owned());
    } else {
        walk(path, &mut files)?;
    }
    files.sort();
    Ok(files)
}

#[derive(Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub endpoint: String,
    pub detail: String,
}

pub fn summary(findings: &[Finding]) -> Value {
    let errors = findings.iter().filter(|f| f.severity == "error").count();
    json!({"errors": errors, "warnings": findings.len() - errors})
}

pub fn markdown_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;")
        .replace('`', "&#96;")
        .replace(['\r', '\n'], " ")
}

pub fn findings_md(findings: &Value) -> String {
    let mut md = String::new();
    for f in findings.as_array().into_iter().flatten() {
        md.push_str(&format!(
            "- **{}** `{}` · `{}` · {}\n",
            f["severity"].as_str().unwrap_or_default(),
            f["rule"].as_str().unwrap_or_default(),
            markdown_text(f["endpoint"].as_str().unwrap_or_default()),
            markdown_text(f["detail"].as_str().unwrap_or_default())
        ));
    }
    md
}
