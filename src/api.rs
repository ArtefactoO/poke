use crate::{
    backend::{Finding, findings_md, markdown_text, summary},
    config::Redactions,
    output::write_file,
};
use anyhow::{Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use clap::Args;
use reqwest::{
    Client, Method, Url,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, fs, path::PathBuf, time::Duration};

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    base_url: Option<String>,
    #[arg(long)]
    allow_writes: bool,
    #[command(flatten)]
    ci: crate::adoption::CiOptions,
    #[arg(long, default_value_t = 60_000)]
    timeout_ms: u64,
}

#[derive(Deserialize)]
struct Config {
    api: Api,
}

#[derive(Deserialize)]
struct Api {
    base_url: Option<String>,
    #[serde(default)]
    check_security_headers: bool,
    #[serde(default)]
    roles: BTreeMap<String, Role>,
    endpoints: Vec<Endpoint>,
}

#[derive(Deserialize)]
struct Role {
    header_name: String,
    #[serde(default)]
    header_prefix: String,
    value_env: Option<String>,
    value: Option<String>,
}

#[derive(Deserialize)]
struct Endpoint {
    method: String,
    path: String,
    body: Option<String>,
    #[serde(default = "expected")]
    unauth_expect: Vec<u16>,
    #[serde(default)]
    allow_roles: Vec<String>,
    #[serde(default)]
    deny_roles: Vec<String>,
    #[serde(default)]
    safe_for_fuzz: bool,
    concurrency: Option<usize>,
}

fn expected() -> Vec<u16> {
    vec![401, 403, 302]
}

impl Redactions {
    fn insert_credential(&mut self, value: &str) {
        if value.is_empty() {
            return;
        }
        self.insert(value);
        for encoding in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
            self.insert(&encoding.encode(value));
        }
    }

    fn insert_header(&mut self, key: &HeaderName, value: &str) {
        self.insert_credential(value);
        let value = value.trim();
        if let Some((scheme, token)) = value.split_once(|ch: char| ch.is_ascii_whitespace())
            && (key == header::AUTHORIZATION
                || ["Bearer", "Basic", "Token", "ApiKey"]
                    .iter()
                    .any(|known| scheme.eq_ignore_ascii_case(known)))
        {
            self.insert_credential(token.trim());
        }
        let pairs = value
            .split(';')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
            .collect::<Vec<_>>();
        let is_pair = |pair: &str| {
            pair.split_once('=')
                .is_some_and(|(key, _)| HeaderName::from_bytes(key.trim().as_bytes()).is_ok())
        };
        if key == header::COOKIE || (pairs.len() > 1 && pairs.iter().all(|pair| is_pair(pair))) {
            for pair in pairs {
                if let Some((_, value)) = pair.split_once('=') {
                    self.insert_credential(value.trim().trim_matches('"'));
                }
            }
        }
    }
}

type Auth = (HeaderName, HeaderValue);

impl Role {
    fn header_name(&self) -> Result<HeaderName> {
        let key = HeaderName::from_bytes(self.header_name.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid API role header name"))?;
        ensure!(
            !matches!(
                key.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-authorization"
                    | "expect"
            ),
            "invalid API role header name"
        );
        Ok(key)
    }

    fn header_value(&self, value: &str) -> Result<(String, HeaderValue)> {
        ensure!(!value.trim().is_empty(), "API role credential is empty");
        let combined = format!("{}{value}", self.header_prefix);
        let mut header = HeaderValue::from_str(&combined)
            .map_err(|_| anyhow::anyhow!("invalid API role header value"))?;
        header.set_sensitive(true);
        Ok((combined, header))
    }
}

fn credentials(
    roles: BTreeMap<String, Role>,
    redactions: &mut Redactions,
) -> Result<BTreeMap<String, Auth>> {
    roles
        .into_iter()
        .map(|(name, role)| {
            let value = match (&role.value_env, &role.value) {
                (Some(env), None) => std::env::var(env).map_err(|_| {
                    anyhow::anyhow!("API credential environment variable is unavailable")
                })?,
                (None, Some(value)) => value.clone(),
                _ => bail!("each API role requires exactly one of value_env or value"),
            };
            let key = role.header_name()?;
            let (combined, header) = role.header_value(&value)?;
            redactions.insert_credential(&value);
            redactions.insert_header(&key, &combined);
            Ok((name, (key, header)))
        })
        .collect()
}

fn is_write(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn denied(status: u16) -> bool {
    matches!(status, 401 | 403)
}

fn insecure_cookie(value: &[u8]) -> bool {
    let attributes = value.split(|b| *b == b';').skip(1);
    let mut http_only = false;
    let mut same_site = false;
    for attr in attributes {
        if attr.trim_ascii().eq_ignore_ascii_case(b"HttpOnly") {
            http_only = true;
        }
        if let Some((name, value)) = attr
            .iter()
            .position(|b| *b == b'=')
            .map(|i| (&attr[..i], &attr[i + 1..]))
        {
            same_site |= name.trim_ascii().eq_ignore_ascii_case(b"SameSite")
                && [b"Strict".as_slice(), b"Lax", b"None"]
                    .iter()
                    .any(|mode| value.trim_ascii().eq_ignore_ascii_case(mode));
        }
    }
    !http_only || !same_site
}

const LEAK: &[&[u8]] = &[
    b"panic:",
    b"goroutine ",
    b"sqlstate",
    b"pq:",
    b"traceback (most recent",
    b"begin private key",
    b"begin rsa private key",
];

#[derive(Default)]
struct LeakScan {
    tail: Vec<u8>,
    found: bool,
}

impl LeakScan {
    fn feed(&mut self, bytes: &[u8]) {
        if self.found {
            return;
        }
        self.tail.extend(bytes.iter().map(u8::to_ascii_lowercase));
        self.found = LEAK.iter().any(|marker| {
            self.tail
                .windows(marker.len())
                .any(|window| window == *marker)
        });
        let overlap = LEAK.iter().map(|marker| marker.len()).max().unwrap() - 1;
        if self.tail.len() > overlap {
            self.tail.drain(..self.tail.len() - overlap);
        }
    }
}

struct Response {
    status: u16,
    no_nosniff: bool,
    no_csp: bool,
    cookie: bool,
    leak: bool,
}

async fn request(
    client: &Client,
    method: &Method,
    url: &Url,
    auth: Option<&Auth>,
    body: Option<&str>,
) -> Result<Response> {
    let mut request = client.request(method.clone(), url.clone());
    if let Some((key, value)) = auth {
        request = request.header(key, value.clone());
    }
    if let Some(body) = body {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_owned());
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("API request failed"))?;
    let headers = response.headers();
    let header_text = |headers: &HeaderMap, key| {
        headers
            .get(key)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let html = header_text(headers, header::CONTENT_TYPE)
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("text/html");
    let mut result = Response {
        status: response.status().as_u16(),
        no_nosniff: !header_text(headers, header::X_CONTENT_TYPE_OPTIONS)
            .trim()
            .eq_ignore_ascii_case("nosniff"),
        no_csp: html
            && url.path() == "/"
            && header_text(headers, header::CONTENT_SECURITY_POLICY)
                .trim()
                .is_empty(),
        cookie: headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|value| insecure_cookie(value.as_bytes())),
        leak: false,
    };
    let mut scan = LeakScan::default();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("API response body read failed"))?
    {
        scan.feed(&chunk);
        if scan.found {
            break;
        }
    }
    result.leak = scan.found;
    Ok(result)
}

#[derive(Serialize)]
struct Check<'a> {
    endpoint: String,
    role: String,
    check: &'a str,
    status: u16,
}

struct Audit<'a> {
    checks: Vec<Check<'a>>,
    findings: Vec<Finding>,
    redactions: Redactions,
    headers: bool,
}

impl<'a> Audit<'a> {
    fn observe(
        &mut self,
        response: &Response,
        endpoint: &str,
        role: &str,
        check: &'a str,
        failure: Option<(&'static str, &'static str)>,
    ) {
        let endpoint = self.redactions.text(endpoint);
        self.checks.push(Check {
            endpoint: endpoint.clone(),
            role: self.redactions.text(role),
            check,
            status: response.status,
        });
        let mut finding = |rule, severity, message| {
            self.findings.push(Finding {
                rule,
                severity,
                endpoint: endpoint.clone(),
                detail: self.redactions.text(&format!(
                    "{check}, {role}, HTTP {} · {message}",
                    response.status
                )),
            });
        };
        if let Some((rule, message)) = failure {
            finding(rule, "error", message);
        }
        if response.cookie {
            finding(
                "api_insecure_cookie",
                "error",
                "Set-Cookie requires HttpOnly and SameSite",
            );
        }
        if response.leak {
            finding(
                "api_info_leak",
                "error",
                "response contains an internal error or private key marker",
            );
        }
        if self.headers && response.no_nosniff {
            finding(
                "api_missing_security_header",
                "warning",
                "X-Content-Type-Options: nosniff",
            );
        }
        if self.headers && response.no_csp {
            finding(
                "api_missing_security_header",
                "warning",
                "Content-Security-Policy",
            );
        }
    }
}

fn endpoint_url(base: &Url, path: &str) -> Result<Url> {
    ensure!(
        path.starts_with('/')
            && !path.starts_with("//")
            && !path.contains(['\\', '#', '\r', '\n', '\t']),
        "API endpoint requires an origin-relative path"
    );
    let url = base
        .join(path)
        .map_err(|_| anyhow::anyhow!("invalid API endpoint path"))?;
    ensure!(
        base.origin() == url.origin(),
        "API endpoint escaped its base origin"
    );
    Ok(url)
}

fn prepare_endpoints(
    endpoints: Vec<Endpoint>,
    base: &Url,
    has_role: impl Fn(&str) -> bool,
    allow_writes: bool,
) -> Result<Vec<(Endpoint, Method, Url)>> {
    ensure!(
        !endpoints.is_empty(),
        "API config requires at least one endpoint"
    );
    endpoints
        .into_iter()
        .map(|ep| {
            let method = Method::from_bytes(ep.method.as_bytes())
                .map_err(|_| anyhow::anyhow!("invalid API method"))?;
            ensure!(
                is_write(&method) || matches!(method, Method::GET | Method::HEAD | Method::OPTIONS),
                "unsupported API method"
            );
            let url = endpoint_url(base, &ep.path)?;
            ensure!(
                !ep.unauth_expect.is_empty()
                    && ep.unauth_expect.iter().all(|s| (100..=599).contains(s)),
                "invalid unauth_expect"
            );
            ensure!(
                ep.allow_roles
                    .iter()
                    .chain(&ep.deny_roles)
                    .all(|name| has_role(name)),
                "endpoint references an unknown role"
            );
            ensure!(
                ep.allow_roles
                    .iter()
                    .all(|role| !ep.deny_roles.contains(role)),
                "endpoint roles cannot both allow and deny access"
            );
            ensure!(
                ep.concurrency.is_none_or(|n| (1..=64).contains(&n)),
                "API concurrency must be 1 through 64"
            );
            if allow_writes && ep.safe_for_fuzz {
                ensure!(
                    !ep.allow_roles.is_empty(),
                    "API resilience checks require an allowed role"
                );
            }
            Ok((ep, method, url))
        })
        .collect()
}

async fn audit(api: Api, base: Url, opts: &Options) -> Result<u8> {
    let mut redactions = Redactions::default();
    let roles = credentials(api.roles, &mut redactions)?;
    let endpoints = prepare_endpoints(
        api.endpoints,
        &base,
        |name| roles.contains_key(name),
        opts.allow_writes,
    )?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(opts.timeout_ms))
        .build()
        .map_err(|_| anyhow::anyhow!("could not initialize API HTTP client"))?;
    let mut audit = Audit {
        checks: Vec::new(),
        findings: Vec::new(),
        redactions,
        headers: api.check_security_headers,
    };
    if api.check_security_headers
        && !endpoints
            .iter()
            .any(|(_, method, url)| *method == Method::GET && url.path() == "/")
    {
        let root = endpoint_url(&base, "/")?;
        let response = request(&client, &Method::GET, &root, None, None).await?;
        audit.observe(&response, "GET /", "unauthenticated", "headers", None);
    }
    for (ep, method, url) in endpoints {
        let endpoint = format!("{method} {}", url.path());
        let body = ep.body.as_deref();
        let write = is_write(&method);
        let response = request(&client, &method, &url, None, body).await?;
        let success = |status| (200..300).contains(&status);
        let failure = (success(response.status)
            || !ep.unauth_expect.contains(&response.status)
            || (write && !denied(response.status)))
        .then_some((
            "api_unauth_bypass",
            "expected configured unauthenticated denial",
        ));
        audit.observe(
            &response,
            &endpoint,
            "unauthenticated",
            "unauthenticated",
            failure,
        );

        for name in ep
            .deny_roles
            .iter()
            .filter(|name| !write || name.as_str() == "viewer")
        {
            let response = request(&client, &method, &url, roles.get(name), body).await?;
            let failure = (!denied(response.status))
                .then_some(("api_rbac_escalation", "expected HTTP 401 or 403"));
            audit.observe(&response, &endpoint, name, "denied role", failure);
        }
        if !write || opts.allow_writes {
            for name in &ep.allow_roles {
                let response = request(&client, &method, &url, roles.get(name), body).await?;
                let failure = (response.status >= 500 || (!write && !success(response.status)))
                    .then_some(("api_5xx_error", "unexpected status for allowed role"));
                audit.observe(&response, &endpoint, name, "allowed role", failure);
            }
        }

        if opts.allow_writes && ep.safe_for_fuzz {
            let name = &ep.allow_roles[0];
            let auth = roles.get(name);
            let oversized = format!(r#"{{"value":"{}"}}"#, "x".repeat(16 * 1024));
            for payload in ["{bad", "", &oversized] {
                let response = request(&client, &method, &url, auth, Some(payload)).await?;
                let failure = (response.status >= 500 || response.leak).then_some((
                    "api_malformed_5xx",
                    "malformed input caused a server error or information leak",
                ));
                audit.observe(&response, &endpoint, name, "malformed input", failure);
            }
            let requests = (0..ep.concurrency.unwrap_or(4))
                .map(|_| request(&client, &method, &url, auth, body));
            for response in futures_util::future::join_all(requests).await {
                let response = response?;
                let failure = (response.status >= 500 || response.leak).then_some((
                    "api_concurrency_5xx",
                    "parallel duplicate caused a server error or information leak",
                ));
                audit.observe(&response, &endpoint, name, "parallel duplicate", failure);
            }
        }
    }

    let summary = summary(&audit.findings);
    let mut md = format!(
        "# API audit\n\nErrors: {} · Warnings: {}\n\n",
        summary["errors"], summary["warnings"]
    );
    let findings = serde_json::to_value(&audit.findings)?;
    md.push_str(&findings_md(&findings));
    md.push_str("\n| Endpoint | Role | Check | HTTP |\n| --- | --- | --- | ---: |\n");
    for check in &audit.checks {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            markdown_text(&check.endpoint),
            markdown_text(&check.role),
            check.check,
            check.status
        ));
    }
    write_file(&opts.out.join("api-report.md"), md)
        .map_err(|_| anyhow::anyhow!("could not write API Markdown report"))?;
    write_file(
        &opts.out.join("api-report.json"),
        serde_json::to_vec_pretty(&json!({
            "summary": summary, "checks": audit.checks, "findings": audit.findings,
        }))?,
    )
    .map_err(|_| anyhow::anyhow!("could not write API JSON report"))?;
    opts.ci
        .emit(&findings, Some(&opts.config), &audit.redactions)?;
    Ok(u8::from(summary["errors"] != 0))
}

fn read_config(path: &std::path::Path) -> Result<Config> {
    let input =
        fs::read_to_string(path).map_err(|_| anyhow::anyhow!("could not read API config"))?;
    toml::from_str(&input).map_err(|_| anyhow::anyhow!("invalid API TOML config"))
}

fn base_url(api: &Api, override_url: Option<&str>) -> Result<Url> {
    let base = override_url
        .or(api.base_url.as_deref())
        .ok_or_else(|| anyhow::anyhow!("API base_url is required"))?;
    let base = Url::parse(base).map_err(|_| anyhow::anyhow!("invalid API base URL"))?;
    ensure!(
        matches!(base.scheme(), "http" | "https")
            && base.host().is_some()
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none(),
        "expected an HTTP(S) API base URL without credentials, query, or fragment"
    );
    Ok(base)
}

pub fn validate_config(path: &std::path::Path) -> Result<()> {
    let api = read_config(path)?.api;
    let base = base_url(&api, None)?;
    for role in api.roles.values() {
        role.header_name()?;
        match (&role.value_env, &role.value) {
            (Some(env), None) if !env.is_empty() && !env.contains(['=', '\0']) => {
                role.header_value("placeholder")?;
            }
            (None, Some(value)) => {
                role.header_value(value)?;
            }
            _ => bail!("each API role requires exactly one of value_env or value"),
        }
    }
    prepare_endpoints(
        api.endpoints,
        &base,
        |name| api.roles.contains_key(name),
        false,
    )?;
    Ok(())
}

pub async fn run(opts: Options) -> Result<u8> {
    ensure!(opts.timeout_ms > 0, "API timeout must be greater than zero");
    let config = read_config(&opts.config)?;
    let base = base_url(&config.api, opts.base_url.as_deref())?;
    tokio::time::timeout(
        Duration::from_millis(opts.timeout_ms),
        audit(config.api, base, &opts),
    )
    .await
    .map_err(|_| anyhow::anyhow!("API audit timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denial_and_cookie_attributes() {
        assert!(denied(401) && denied(403));
        assert!(!denied(200) && !denied(302));
        assert!(!insecure_cookie(b"example=1; httpONLY; SAMEsite=Lax"));
        assert!(insecure_cookie(b"example=1; SameSite=None"));
        assert!(insecure_cookie(b"example=1; HttpOnly; SameSite="));
        assert!(insecure_cookie(b"HttpOnly=1; SameSite=Lax"));
    }

    #[test]
    fn leak_scans_across_chunks() {
        for marker in LEAK {
            let (a, b) = marker.split_at(2);
            let mut scan = LeakScan::default();
            scan.feed(a);
            scan.feed(b);
            assert!(scan.found);
        }
    }

    #[test]
    fn redacts_raw_and_encoded_values() {
        let mut redactions = Redactions::default();
        redactions.insert_credential("local @+");
        for value in ["local @+", "local%20%40%2B", "local+%40%2b", "bG9jYWwgQCs="] {
            assert_eq!(redactions.text(value), "[REDACTED]");
        }
    }
}
