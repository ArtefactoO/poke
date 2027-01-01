mod go;
mod routes_json;
mod ts;
use ts::{definitions, mock, path_subject, ts_path};

use crate::{
    adoption::{CiOptions, apply_waivers},
    backend::{Finding, findings_md},
    config::SharedConfig,
    output::write_file,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

const METHODS: &str = "GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE|CONNECT|ANY";
type Routes = BTreeSet<(String, String)>;

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum Scope {
    #[default]
    Full,
    Partial,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContractConfig {
    openapi: Option<PathBuf>,
    router: Option<PathBuf>,
    routes_json: Option<PathBuf>,
    mock: Option<PathBuf>,
    api_ref: Option<PathBuf>,
    uimap: Option<PathBuf>,
    ignore_prefix: Option<Vec<String>>,
    openapi_scope: Option<Scope>,
    api_ref_from_openapi: Option<bool>,
}

impl ContractConfig {
    fn paths(&mut self) -> [&mut Option<PathBuf>; 6] {
        [
            &mut self.openapi,
            &mut self.router,
            &mut self.routes_json,
            &mut self.mock,
            &mut self.api_ref,
            &mut self.uimap,
        ]
    }

    pub fn resolve(&mut self, root: &Path) {
        for path in self.paths().into_iter().filter_map(Option::as_mut) {
            if path.is_relative() {
                *path = root.join(&path);
            }
        }
    }

    fn has_implementation(&self) -> bool {
        self.router.is_some() || self.routes_json.is_some()
    }

    pub fn validate_paths(&self) -> Result<()> {
        for (field, path, allow_dir) in [
            ("openapi", &self.openapi, false),
            ("router", &self.router, true),
            ("routes_json", &self.routes_json, false),
            ("mock", &self.mock, true),
            ("api_ref", &self.api_ref, false),
            ("uimap", &self.uimap, false),
        ] {
            ensure!(
                path.as_ref()
                    .is_none_or(|path| path.is_file() || (allow_dir && path.is_dir())),
                "contract.{field} does not point to an existing {}",
                if allow_dir {
                    "file or directory"
                } else {
                    "file"
                }
            );
        }
        ensure!(
            self.api_ref_from_openapi != Some(true) || self.openapi.is_some(),
            "contract.api_ref_from_openapi requires contract.openapi"
        );
        ensure!(
            self.openapi_scope != Some(Scope::Partial)
                || (self.openapi.is_some() && self.has_implementation()),
            "contract.openapi_scope partial requires contract.openapi and either contract.router or contract.routes_json"
        );
        Ok(())
    }
}

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    openapi: Option<PathBuf>,
    #[arg(long)]
    router: Option<PathBuf>,
    #[arg(long)]
    routes_json: Option<PathBuf>,
    #[arg(long)]
    mock: Option<PathBuf>,
    #[arg(long)]
    api_ref: Option<PathBuf>,
    #[arg(long)]
    uimap: Option<PathBuf>,
    #[arg(long, value_delimiter = ',')]
    ignore_prefix: Option<Vec<String>>,
    #[arg(long, value_enum)]
    openapi_scope: Option<Scope>,
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    api_ref_from_openapi: Option<bool>,
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    ci: CiOptions,
}

fn normalize(path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next()?.trim_end_matches('/');
    if !path.starts_with('/') && !path.is_empty() {
        return None;
    }
    let parts = path.split('/').map(|part| {
        if part.starts_with(':') || (part.starts_with('{') && part.ends_with('}')) {
            ":param"
        } else {
            part
        }
    });
    let path = parts.collect::<Vec<_>>().join("/");
    Some(if path.is_empty() { "/".into() } else { path })
}

fn add(routes: &mut Routes, method: &str, path: &str) {
    let method = method.to_ascii_uppercase();
    if path.starts_with('/')
        && METHODS.split('|').any(|allowed| allowed == method)
        && let Some(path) = normalize(path)
    {
        routes.insert((method, path));
    }
}

fn add_endpoint(routes: &mut Routes, entry: &str, default_method: &str) {
    let (method, path) = entry.split_once(' ').unwrap_or((default_method, entry));
    add(routes, method, path.trim());
}

fn local_pointer<'a>(
    document: &'a yaml_serde::Value,
    reference: &str,
) -> Option<&'a yaml_serde::Value> {
    let fragment = reference.strip_prefix('#')?;
    let mut bytes = fragment.as_bytes();
    let mut decoded = Vec::new();
    while let Some((&byte, rest)) = bytes.split_first() {
        if byte == b'%' {
            let digits = std::str::from_utf8(rest.get(..2)?).ok()?;
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            decoded.push(u8::from_str_radix(digits, 16).ok()?);
            bytes = &rest[2..];
        } else {
            decoded.push(byte);
            bytes = rest;
        }
    }

    let mut target = document;
    for segment in std::str::from_utf8(&decoded)
        .ok()?
        .strip_prefix('/')?
        .split('/')
    {
        let mut key = String::new();
        let mut chars = segment.chars();
        while let Some(ch) = chars.next() {
            key.push(match ch {
                '~' => match chars.next()? {
                    '0' => '~',
                    '1' => '/',
                    _ => return None,
                },
                _ => ch,
            });
        }
        target = if let Some(sequence) = target.as_sequence() {
            if key != "0"
                && (!key.starts_with(|c| matches!(c, '1'..='9'))
                    || !key.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            sequence.get(key.parse::<usize>().ok()?)?
        } else {
            target.as_mapping()?.get(key.as_str())?
        };
    }
    Some(target)
}

fn openapi(input: &str) -> Result<Routes> {
    let spec: yaml_serde::Value =
        yaml_serde::from_str(input).map_err(|_| anyhow::anyhow!("invalid OpenAPI document"))?;
    ensure!(
        spec["openapi"]
            .as_str()
            .is_some_and(|version| version.starts_with("3.")),
        "expected OpenAPI 3.x"
    );
    let paths = spec["paths"]
        .as_mapping()
        .context("expected an OpenAPI paths object")?;
    let mut routes = Routes::new();
    for (path, mut item) in paths.iter().filter_map(|(path, item)| {
        path.as_str()
            .filter(|path| path.starts_with('/'))
            .map(|path| (path, item))
    }) {
        let mut visited = BTreeSet::new();
        loop {
            let fields = item
                .as_mapping()
                .context("contract_openapi_unresolved_ref: expected a Path Item object")?;
            for method in fields.keys().filter_map(yaml_serde::Value::as_str) {
                if !method.eq_ignore_ascii_case("any") {
                    add(&mut routes, method, path);
                }
            }
            let Some(reference) = fields.get("$ref") else {
                break;
            };
            let reference = reference
                .as_str()
                .context("contract_openapi_unresolved_ref: Path Item $ref must be a string")?;
            ensure!(
                visited.insert(reference),
                "contract_openapi_unresolved_ref: cyclic Path Item $ref"
            );
            item = local_pointer(&spec, reference)
                .context("contract_openapi_unresolved_ref: Path Item $ref does not resolve to a local document location")?;
        }
    }
    Ok(routes)
}

struct Token<'a> {
    text: &'a str,
    close: Option<usize>,
}

fn syntax(input: &str) -> Vec<Token<'_>> {
    // Strings, comments and route regex literals are opaque to the bracket matcher.
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r#"(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60|/\^?\\/(?:\[[^\]\n]*\]|[^/\\\n\[]|\\.)*/[dgimsuvy]*|[$\w]+|===|==|\|\||&&|\S"#,
    ).unwrap()
    });
    let mut tokens: Vec<Token<'_>> = Vec::new();
    let mut groups = Vec::new();
    for token in TOKEN.find_iter(input) {
        let text = token.as_str();
        if text.starts_with("//") || text.starts_with("/*") {
            continue;
        }
        let index = tokens.len();
        match text {
            "(" | "[" | "{" => groups.push((text, index)),
            ")" | "]" | "}" => {
                if let Some(&(open, start)) = groups.last()
                    && matches!((open, text), ("(", ")") | ("[", "]") | ("{", "}"))
                {
                    tokens[start].close = Some(index);
                    groups.pop();
                }
            }
            _ => {}
        }
        tokens.push(Token { text, close: None });
    }
    tokens
}

fn literal(text: &str) -> Option<&str> {
    let quote = text.as_bytes().first()?;
    if matches!(quote, b'"' | b'\'' | 96) && text.as_bytes().last() == Some(quote) {
        text.get(1..text.len() - 1)
    } else {
        None
    }
}

fn top_level(tokens: &[Token<'_>], start: usize, end: usize) -> impl Iterator<Item = usize> {
    std::iter::successors(Some(start), move |&index| {
        tokens
            .get(index)
            .map(|token| token.close.unwrap_or(index) + 1)
    })
    .take_while(move |&index| index < end)
}

type Branch = (Option<String>, Option<String>);

type Strings = BTreeMap<String, String>;

fn valid_method(value: &str) -> bool {
    METHODS
        .split('|')
        .any(|allowed| allowed.eq_ignore_ascii_case(value))
}

fn arguments(tokens: &[Token<'_>], open: usize, close: usize) -> Vec<(usize, usize)> {
    let mut start = open + 1;
    let mut args = Vec::new();
    for end in top_level(tokens, start, close)
        .filter(|&i| tokens[i].text == ",")
        .chain(std::iter::once(close))
    {
        if start < end {
            args.push((start, end));
        }
        start = end + 1;
    }
    args
}

fn join_path(prefix: &str, path: &str) -> String {
    format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn expression(tokens: &[Token<'_>], a: usize, b: usize, values: &Strings) -> Option<String> {
    let (value, end) = expr(tokens, a, b, values)?;
    (end == b).then_some(value)
}

fn expr(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    values: &Strings,
) -> Option<(String, usize)> {
    fn atom(
        tokens: &[Token<'_>],
        start: usize,
        end: usize,
        values: &Strings,
    ) -> Option<(String, usize)> {
        if start >= end {
            return None;
        }
        let text = tokens[start].text;
        if let Some(value) = literal(text) {
            if text.starts_with('`') && value.contains("${") {
                return None;
            }
            return Some((value.into(), start + 1));
        }
        if text == "(" {
            let close = tokens[start].close.filter(|&close| close < end)?;
            return Some((expression(tokens, start + 1, close, values)?, close + 1));
        }
        if text == "string" && start + 1 < end && tokens[start + 1].text == "(" {
            let close = tokens[start + 1].close.filter(|&close| close < end)?;
            return Some((expression(tokens, start + 2, close, values)?, close + 1));
        }
        if start + 2 < end
            && tokens[start + 1].text == "."
            && let Some(value) = values.get(&format!("{text}.{}", tokens[start + 2].text))
        {
            return Some((value.clone(), start + 3));
        }
        if start + 3 < end
            && tokens[start + 1].text == "."
            && tokens[start + 2].text == "Sprintf"
            && tokens[start + 3].text == "("
        {
            let close = tokens[start + 3].close.filter(|&close| close < end)?;
            let args = arguments(tokens, start + 3, close);
            let (&(first, last), rest) = args.split_first()?;
            let format = expression(tokens, first, last, values)?;
            let mut output = String::new();
            let mut chars = format.chars();
            let mut rest = rest.iter();
            while let Some(ch) = chars.next() {
                if ch != '%' {
                    output.push(ch);
                    continue;
                }
                match chars.next()? {
                    's' => {
                        let &(a, b) = rest.next()?;
                        output.push_str(&expression(tokens, a, b, values)?);
                    }
                    '%' => output.push('%'),
                    _ => return None,
                }
            }
            if rest.next().is_none() {
                return Some((output, close + 1));
            }
        }
        values.get(text).cloned().map(|value| (value, start + 1))
    }

    let (mut value, mut next) = atom(tokens, start, end, values)?;
    while next < end && tokens[next].text == "+" {
        let (part, after) = atom(tokens, next + 1, end, values)?;
        value.push_str(&part);
        next = after;
    }
    Some((value, next))
}

fn method(tokens: &[Token<'_>], a: usize, b: usize, values: &Strings) -> Option<String> {
    let value = if b == a + 3 && tokens[a + 1].text == "." {
        tokens[a + 2].text.strip_prefix("Method")?.into()
    } else {
        expression(tokens, a, b, values)?
    };
    valid_method(&value).then(|| value.to_ascii_uppercase())
}

fn predicate(
    tokens: &[Token<'_>],
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> Branch {
    if let Some(operator) =
        top_level(tokens, 0, tokens.len()).find(|&i| matches!(tokens[i].text, "===" | "=="))
        && operator > 0
        && let Some(value) = expression(tokens, operator + 1, tokens.len(), constants)
    {
        let subject = tokens[operator - 1].text;
        if matches!(subject, "method" | "Method") && valid_method(&value) {
            return (Some(value.to_ascii_uppercase()), None);
        }
        if path_subject(subject, relative) {
            return (
                None,
                ts_path(&value, ts::subject_prefix(subject, relative, prefix)),
            );
        }
    }
    if tokens.first().is_none_or(|token| token.text == "!") {
        return (None, None);
    }
    if let Some(index) = tokens.iter().position(|token| token.text == "startsWith")
        && index >= 2
        && tokens[index - 1].text == "."
        && path_subject(tokens[index - 2].text, relative)
        && tokens.get(index + 1).and_then(|token| token.close) == Some(tokens.len() - 1)
        && let Some(value) = expression(tokens, index + 2, tokens.len() - 1, constants)
    {
        let scoped = ts::subject_prefix(tokens[index - 2].text, relative, prefix);
        // A trailing slash denotes the base of a path family.
        return (None, ts_path(&value, scoped));
    }
    static MATCHER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"\(\?<[^>]+>[^/]*\)|\(\[\^/\]\+\)|\[\^/\]\+|\([^/]+\)|\\[dw]\+|\\d\{[0-9,]+\}|\.\+"#,
        )
        .unwrap()
    });
    for window in tokens.windows(5) {
        let regex_arg = if window[1].text == "."
            && matches!(window[2].text, "test" | "exec")
            && window[3].text == "("
            && path_subject(window[4].text, relative)
        {
            Some((window[0].text, window[4].text))
        } else if window[1].text == "."
            && window[2].text == "match"
            && window[3].text == "("
            && path_subject(window[0].text, relative)
        {
            Some((window[4].text, window[0].text))
        } else {
            None
        };
        if let Some((value, subject)) = regex_arg
            && let Some((pattern, _flags)) =
                value.strip_prefix('/').and_then(|v| v.rsplit_once('/'))
        {
            let path = MATCHER
                .replace_all(
                    pattern.trim_start_matches('^').trim_end_matches('$'),
                    ":param",
                )
                .replace(r"\/", "/");
            if path.starts_with('/')
                && path.split('/').nth(1) != Some(":param")
                && !pattern.contains('|')
            {
                return (
                    None,
                    ts_path(&path, ts::subject_prefix(subject, relative, prefix)),
                );
            }
        }
    }
    (None, None)
}

fn predicate_with_indices(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> Branch {
    let term = tokens[start..end]
        .iter()
        .map(|token| Token {
            text: token.text,
            close: token.close.and_then(|close| close.checked_sub(start)),
        })
        .collect::<Vec<_>>();
    predicate(&term, constants, relative, prefix)
}

fn branches(
    tokens: &[Token<'_>],
    mut start: usize,
    mut end: usize,
    constants: &Strings,
    relative: &Strings,
    prefix: Option<&str>,
) -> BTreeSet<Branch> {
    while start < end && tokens[start].text == "(" && tokens[start].close == Some(end - 1) {
        start += 1;
        end -= 1;
    }
    let join = |op| top_level(tokens, start, end).filter(move |&index| tokens[index].text == op);
    let mut alternatives = join("||").peekable();
    if alternatives.peek().is_some() {
        let mut combined = BTreeSet::new();
        for boundary in alternatives.chain(std::iter::once(end)) {
            combined.extend(branches(
                tokens, start, boundary, constants, relative, prefix,
            ));
            start = boundary + 1;
        }
        return combined;
    }
    let mut terms = join("&&").peekable();
    if terms.peek().is_none() {
        return BTreeSet::from([predicate_with_indices(
            tokens, start, end, constants, relative, prefix,
        )]);
    }

    let mut combined = BTreeSet::from([(None, None)]);
    for boundary in terms.by_ref().chain(std::iter::once(end)) {
        let next = branches(tokens, start, boundary, constants, relative, prefix);
        let mut intersection = BTreeSet::new();
        for (method, path) in &combined {
            for (other_method, other_path) in &next {
                if (method.is_none() || other_method.is_none() || method == other_method)
                    && (path.is_none() || other_path.is_none() || path == other_path)
                {
                    intersection.insert((
                        method.clone().or_else(|| other_method.clone()),
                        path.clone().or_else(|| other_path.clone()),
                    ));
                }
            }
        }
        combined = intersection;
        start = boundary + 1;
    }
    combined
}

fn uimap(input: &str) -> Result<Routes> {
    let map: Value =
        serde_json::from_str(input).map_err(|_| anyhow::anyhow!("invalid UIMAP JSON"))?;
    let pages = map["routes"]
        .as_array()
        .or_else(|| map["pages"].as_array())
        .ok_or_else(|| anyhow::anyhow!("UIMAP has no route array"))?;
    let mut routes = Routes::new();
    for page in pages {
        for call in page["api_calls"].as_array().into_iter().flatten() {
            if let Some(entry) = call["endpoint"].as_str().or_else(|| call.as_str()) {
                add_endpoint(&mut routes, entry, "ANY");
            }
        }
    }
    routes.retain(|(_, path)| path.starts_with("/api/"));
    Ok(routes)
}

fn coverage(source: &Routes, method: &str, path: &str, allow_parameters: bool) -> bool {
    source.iter().any(|(m, p)| {
        (m == method || m == "ANY" || method == "ANY")
            && (p == path || (allow_parameters && parameter_match(p, path)))
    })
}

fn parameter_match(pattern: &str, path: &str) -> bool {
    pattern.split('/').count() == path.split('/').count()
        && pattern
            .split('/')
            .zip(path.split('/'))
            .all(|(expected, actual)| expected == actual || expected == ":param")
}

fn documented_pattern(open: &Routes, method: &str, path: &str) -> bool {
    open.iter().any(|(verb, concrete)| {
        (verb == method || method == "ANY") && parameter_match(path, concrete)
    })
}

fn compare(
    findings: &mut Vec<Finding>,
    routes: &Routes,
    covered: impl Fn(&str, &str) -> bool,
    rule: &'static str,
    severity: &'static str,
    detail: &str,
) {
    for (method, path) in routes {
        if !covered(method, path) {
            findings.push(Finding {
                rule,
                severity,
                endpoint: format!("{method} {path}"),
                detail: detail.into(),
            });
        }
    }
}

pub fn run(opts: Options) -> Result<u8> {
    let (shared, redactions) = opts
        .config
        .as_deref()
        .map(SharedConfig::read)
        .transpose()?
        .unwrap_or_default();
    let config = shared.contract.unwrap_or_default();
    let input = ContractConfig {
        openapi: opts.openapi.or(config.openapi),
        router: opts.router.or(config.router),
        routes_json: opts.routes_json.or(config.routes_json),
        mock: opts.mock.or(config.mock),
        api_ref: opts.api_ref.or(config.api_ref),
        uimap: opts.uimap.or(config.uimap),
        ignore_prefix: opts.ignore_prefix.or(config.ignore_prefix),
        openapi_scope: opts.openapi_scope.or(config.openapi_scope),
        api_ref_from_openapi: opts.api_ref_from_openapi.or(config.api_ref_from_openapi),
    };
    let scope = input.openapi_scope.unwrap_or_default();
    let from_openapi = input.api_ref_from_openapi.unwrap_or_default();
    let has_implementation = input.has_implementation();
    ensure!(
        input.openapi.is_some() || input.router.is_some() || input.routes_json.is_some(),
        "supply OpenAPI, a Go router or --routes-json"
    );
    ensure!(
        !from_openapi || input.openapi.is_some(),
        "api-ref-from-openapi requires OpenAPI"
    );
    ensure!(
        scope == Scope::Full || (input.openapi.is_some() && has_implementation),
        "partial OpenAPI scope requires OpenAPI and either a Go router or --routes-json"
    );
    ensure!(
        input.mock.is_some()
            || input.api_ref.is_some()
            || input.uimap.is_some()
            || from_openapi
            || input.routes_json.is_some()
            || (input.openapi.is_some() && input.router.is_some()),
        "supply a consumer, --routes-json, or both OpenAPI and a Go router"
    );
    let open = input
        .openapi
        .as_ref()
        .map(|p| openapi(&fs::read_to_string(p)?))
        .transpose()?;
    let go = input.router.as_deref().map(go::scan).transpose()?;
    let routes_json = input
        .routes_json
        .as_deref()
        .map(routes_json::read)
        .transpose()?;
    let mock = input.mock.as_deref().map(mock).transpose()?;
    let doc = if from_openapi {
        open.clone()
    } else {
        input
            .api_ref
            .as_ref()
            .map(|p| Ok::<_, anyhow::Error>(definitions(&fs::read_to_string(p)?)))
            .transpose()?
    };
    let live = input
        .uimap
        .map(|p| uimap(&fs::read_to_string(p)?))
        .transpose()?;
    let ignored = input.ignore_prefix.unwrap_or_else(|| {
        ["/healthz", "/readyz", "/livez", "/metrics", "/__dev"]
            .map(str::to_owned)
            .into()
    });
    let empty_router = go.as_ref().is_some_and(BTreeSet::is_empty);
    let sources = [
        ("openapi", open),
        ("router", go),
        ("routes_json", routes_json),
        ("mock", mock),
        ("api_ref", doc),
        ("uimap", live),
    ]
    .into_iter()
    .filter_map(|(name, set)| {
        set.map(|mut set| {
            set.retain(|(_, path)| {
                !ignored.iter().any(|prefix| {
                    let prefix = prefix.trim_end_matches('/');
                    path == prefix
                        || path
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            });
            (name, set)
        })
    })
    .collect::<BTreeMap<_, _>>();
    let mut findings = Vec::new();
    if empty_router
        && (sources.contains_key("uimap")
            || ["openapi", "mock", "api_ref"]
                .into_iter()
                .any(|name| sources.get(name).is_some_and(|routes| !routes.is_empty())))
    {
        findings.push(Finding {
            rule: "contract_empty_source",
            severity: "warning",
            endpoint: "router".into(),
            detail: "No routes found in the Go router source. Verify the input path.".into(),
        });
    }
    let implemented_routes: Routes = ["router", "routes_json"]
        .into_iter()
        .filter_map(|name| sources.get(name))
        .flatten()
        .cloned()
        .collect();
    if let Some(open) = sources.get("openapi")
        && has_implementation
    {
        let rule = "contract_router_openapi_drift";
        if scope == Scope::Full {
            compare(
                &mut findings,
                &implemented_routes,
                |method, path| {
                    coverage(open, method, path, false) || documented_pattern(open, method, path)
                },
                rule,
                "error",
                "Implemented route absent from OpenAPI",
            );
        }
        compare(
            &mut findings,
            open,
            |method, path| coverage(&implemented_routes, method, path, true),
            rule,
            "error",
            "OpenAPI route absent from implementation",
        );
    }
    let backend: Routes = implemented_routes
        .iter()
        .chain(sources.get("openapi").into_iter().flatten())
        .cloned()
        .collect();
    let backend_api = backend
        .iter()
        .filter(|(_, path)| path.starts_with("/api/"))
        .cloned()
        .collect();
    for (source, orphan, missing) in [
        ("mock", "contract_mock_orphan", "contract_mock_missing"),
        (
            "api_ref",
            "contract_apiref_orphan",
            "contract_apiref_missing",
        ),
        ("uimap", "contract_uimap_undocumented", ""),
    ] {
        if let Some(routes) = sources.get(source) {
            compare(
                &mut findings,
                routes,
                |method, path| {
                    coverage(&backend, method, path, false)
                        || coverage(&implemented_routes, method, path, true)
                },
                orphan,
                "error",
                &format!("{source} endpoint absent from backend"),
            );
            if !missing.is_empty() {
                compare(
                    &mut findings,
                    &backend_api,
                    |method, path| {
                        coverage(routes, method, path, false)
                            || (from_openapi
                                && source == "api_ref"
                                && coverage(&implemented_routes, method, path, false)
                                && documented_pattern(routes, method, path))
                    },
                    missing,
                    "warning",
                    &format!("Backend endpoint absent from {source}"),
                );
            }
        }
    }
    let mut findings: Vec<Value> = findings.into_iter().map(|finding| json!(finding)).collect();
    let suppressed = apply_waivers(&mut findings, &shared.waivers);
    let summary = json!({
        "errors": findings.iter().filter(|finding| finding["severity"] == "error").count(),
        "warnings": findings.iter().filter(|finding| finding["severity"] == "warning").count(),
        "suppressed": suppressed.len()
    });
    let mut report = json!({
        "summary": summary, "metadata": {"openapi_scope": scope}, "openapi_scope": scope,
        "findings": findings, "suppressed": suppressed
    });
    redactions.apply(&mut report);
    let counts = sources
        .iter()
        .map(|(name, routes)| (*name, routes.len()))
        .collect::<BTreeMap<_, _>>();
    let mut md = format!(
        "# API contract\n\nErrors: {} · Warnings: {}\n\n",
        summary["errors"], summary["warnings"]
    );
    for (source, count) in &counts {
        md.push_str(&format!("- {source}: {count} routes\n"));
    }
    md.push('\n');
    md.push_str(&findings_md(&report["findings"]));
    write_file(&opts.out.join("contract-report.md"), md)?;
    report["sources"] = json!(counts);
    write_file(
        &opts.out.join("contract-report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    opts.ci.emit(
        &report["findings"],
        opts.config
            .as_deref()
            .or(input.openapi.as_deref())
            .or(input.router.as_deref())
            .or(input.routes_json.as_deref()),
        &redactions,
    )?;
    Ok(u8::from(summary["errors"] != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn has(set: &Routes, method: &str, path: &str) -> bool {
        set.contains(&(method.into(), path.into()))
    }

    #[test]
    fn parses_openapi_yaml_and_json() {
        for input in [
            "openapi: 3.1.0\npaths:\n  /api/v1/items/{id}/:\n    parameters: []\n    get: {}\n",
            r#"{"openapi":"3.0.0","paths":{"/api/v1/items/:name":{"get":{}}}}"#,
        ] {
            let routes = openapi(input).unwrap();
            assert_eq!(routes.len(), 1);
            assert!(has(&routes, "GET", "/api/v1/items/:param"));
        }
    }

    #[test]
    fn parses_router_methods() {
        let routes = go::parse(
            r#"
            mux.HandleFunc("GET /api/v1/items/{name}", h)
            mux.Handle("/api/v1/plain", h)
            mux.HandleFunc("/api/v1/chained", h).Methods(http.MethodDelete, "PATCH")
            r.Post("/api/v1/items/", h)
            r.Method(http.MethodHead, "/api/v1/items/", h)
            r.Handle("POST /api/v1/dynamic/" + action, h)
            // r.Get("/api/v1/comment", h)
        "#,
        );
        assert_eq!(routes.len(), 6);
        assert!(has(&routes, "GET", "/api/v1/items/:param"));
        assert!(has(&routes, "POST", "/api/v1/items"));
        assert!(has(&routes, "DELETE", "/api/v1/chained"));
        assert!(has(&routes, "HEAD", "/api/v1/items"));
        assert!(has(&routes, "ANY", "/api/v1/plain"));
    }

    #[test]
    fn parses_mock_conditions_regex_and_api_reference_prefix() {
        let routes = ts::parse_mock(
            r#"
            if (path === "/api/v1/items" && method === "POST") return foo;
            if (method === "GET" && /^\/api\/v1\/items\/([^/]+)$/.test(path)) { return foo; }
            const table = { "DELETE /api/v1/items/:id": h };
        "#,
        );
        assert!(has(&routes, "POST", "/api/v1/items"), "{routes:?}");
        assert!(has(&routes, "GET", "/api/v1/items/:param"), "{routes:?}");
        assert!(has(&routes, "DELETE", "/api/v1/items/:param"));
        let doc = definitions(
            r#"const x = [{path: '/items/{name}', method: 'GET'}];
             x.map(row => ({ path: "/api/v1" + row.path }));"#,
        );
        assert!(has(&doc, "GET", "/api/v1/items/:param"));
    }
}
