mod routes;

use crate::{adoption::Waiver, contract::ContractConfig};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Deserialize)]
pub struct Config {
    pub name: String,
    pub base_url: String,
    #[serde(default = "viewports")]
    pub viewports: Vec<String>,
    #[serde(default = "themes")]
    pub themes: Vec<String>,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub setup: Option<Setup>,
    #[serde(flatten)]
    pub shared: SharedConfig,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct SharedConfig {
    pub contract: Option<ContractConfig>,
    pub extra_inspectors: Vec<PathBuf>,
    #[serde(rename = "ignore")]
    pub waivers: Vec<Waiver>,
}

pub fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    toml::from_str(&fs::read_to_string(path)?).map_err(|error: toml::de::Error| {
        anyhow::anyhow!(
            "invalid poke configuration at byte {}",
            error.span().map_or(0, |span| span.start)
        )
    })
}

impl SharedConfig {
    pub fn read(path: &Path) -> Result<(Self, Redactions)> {
        #[derive(Deserialize)]
        struct Input {
            #[serde(flatten)]
            shared: SharedConfig,
            setup: Option<Setup>,
        }
        let Input { mut shared, setup } = read_toml(path)?;
        shared.validate(path)?;
        Ok((
            shared,
            setup.map_or_else(Redactions::default, |setup| setup.redactions()),
        ))
    }

    fn validate(&mut self, path: &Path) -> Result<()> {
        for (index, waiver) in self.waivers.iter_mut().enumerate() {
            waiver.validate(index + 1)?;
        }
        let root = path.parent().unwrap_or(Path::new("."));
        for (index, inspector) in self.extra_inspectors.iter_mut().enumerate() {
            if inspector.is_relative() {
                *inspector = root.join(&inspector);
            }
            ensure!(
                inspector.is_file(),
                "extra_inspectors entry {} must point to an existing regular file",
                index + 1
            );
        }
        if let Some(contract) = &mut self.contract {
            contract.resolve(root);
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Setup {
    pub capture_first_visit: bool,
    pub local_storage: BTreeMap<String, String>,
    pub cookies: Vec<Cookie>,
    pub steps: Vec<SetupStep>,
    pub wait_modal_closed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cookie {
    pub name: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SetupStep {
    Selector {
        click: String,
        #[serde(default)]
        optional: bool,
    },
    Role {
        role: String,
        name: String,
        #[serde(default)]
        optional: bool,
    },
}

pub(crate) const REDACTED: &str = "[REDACTED]";

impl Setup {
    pub fn redactions(&self) -> Redactions {
        let secrets = self
            .local_storage
            .values()
            .chain(self.cookies.iter().map(|cookie| &cookie.value));
        let mut values = Vec::new();
        for secret in secrets {
            values.push(secret.clone());
            collect_serialized_strings(secret, 4, &mut values);
        }
        Redactions::new(values.iter())
    }
}

fn collect_serialized_strings(text: &str, remaining: u8, strings: &mut Vec<String>) {
    if remaining == 0 {
        return;
    }
    let raw = text.as_bytes();
    if let Ok(value) = serde_json::from_slice(raw) {
        json_strings(value, remaining - 1, strings);
    }
    let mut previous = Vec::new();
    for decoded in decoded_views(text) {
        if decoded.bytes != raw
            && decoded.bytes != previous
            && let Ok(value) = serde_json::from_slice(&decoded.bytes)
        {
            json_strings(value, remaining - 1, strings);
        }
        previous = decoded.bytes;
    }
}

fn json_strings(value: Value, remaining: u8, strings: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            collect_serialized_strings(&text, remaining, strings);
            strings.push(text);
        }
        Value::Array(values) => values
            .into_iter()
            .for_each(|value| json_strings(value, remaining, strings)),
        Value::Object(values) => values
            .into_iter()
            .for_each(|(_, value)| json_strings(value, remaining, strings)),
        _ => {}
    }
}

struct DecodedView {
    bytes: Vec<u8>,
    source: Vec<usize>,
}

fn decoded_views(text: &str) -> impl Iterator<Item = DecodedView> {
    let percent = text.contains('%');
    let form = text.contains('+');
    [percent, form]
        .into_iter()
        .enumerate()
        .filter(|&(_, enabled)| enabled)
        .map(move |(view, _)| decode_view(text, view == 1))
}

// Each decoded byte retains its offset in the original UTF-8 input.
fn decode_view(text: &str, form: bool) -> DecodedView {
    let input = text.as_bytes();
    let mut bytes = Vec::with_capacity(input.len());
    let mut source = Vec::with_capacity(input.len() + 1);
    let mut index = 0;
    while index < input.len() {
        source.push(index);
        if input[index] == b'%'
            && let Some(digits) = input.get(index + 1..index + 3)
            && digits.iter().all(u8::is_ascii_hexdigit)
        {
            let high = char::from(digits[0]).to_digit(16).unwrap() as u8;
            let low = char::from(digits[1]).to_digit(16).unwrap() as u8;
            bytes.push(high * 16 + low);
            index += 3;
        } else {
            bytes.push(if form && input[index] == b'+' {
                b' '
            } else {
                input[index]
            });
            index += 1;
        }
    }
    source.push(input.len());
    DecodedView { bytes, source }
}

#[derive(Default)]
pub struct Redactions(BTreeSet<String>);

impl Redactions {
    fn new<'a>(secrets: impl Iterator<Item = &'a String>) -> Self {
        let mut redactions = Self::default();
        for secret in secrets {
            let mut add = |value: &str| {
                if value.chars().count() >= 3 {
                    redactions.insert(value);
                    let plain = value.split_whitespace().collect::<Vec<_>>().join(" ");
                    if plain.chars().count() >= 3 {
                        redactions.insert(&plain);
                    }
                }
            };
            add(secret);
            for decoded in decoded_views(secret) {
                if let Ok(value) = std::str::from_utf8(&decoded.bytes) {
                    add(value);
                }
            }
        }
        redactions
    }

    pub fn insert(&mut self, value: &str) {
        if !value.is_empty() {
            self.0.insert(value.to_owned());
        }
    }

    pub fn values(&self) -> &BTreeSet<String> {
        &self.0
    }

    pub fn text(&self, text: &str) -> String {
        if self.0.is_empty() {
            return text.to_owned();
        }
        let mut matches = Vec::new();
        let mut collect = |bytes: &[u8], source: Option<&[usize]>| {
            let original = |offset| source.map_or(offset, |source| source[offset]);
            for secret in &self.0 {
                for (offset, candidate) in bytes.windows(secret.len()).enumerate() {
                    if candidate == secret.as_bytes() {
                        matches.push((original(offset), original(offset + secret.len())));
                    }
                }
            }
        };
        collect(text.as_bytes(), None);
        for view in decoded_views(text) {
            collect(&view.bytes, Some(&view.source));
        }
        if matches.is_empty() {
            return text.to_owned();
        }
        matches.sort_unstable();
        let mut result = String::new();
        let mut cursor = 0;
        for (start, end) in matches {
            if start >= cursor {
                result.push_str(&text[cursor..start]);
                result.push_str(REDACTED);
            }
            cursor = cursor.max(end);
        }
        result.push_str(&text[cursor..]);
        result
    }

    fn keep_query_pair(&self, pair: &str) -> bool {
        let Some((key, value)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
            return true;
        };
        let name: String = key
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric())
            .map(|ch| ch.to_ascii_lowercase())
            .collect();
        let sensitive = [
            "token",
            "secret",
            "password",
            "passwd",
            "credential",
            "apikey",
            "sessionkey",
            "privatekey",
            "signature",
        ];
        !sensitive.iter().any(|needle| name.contains(needle))
            && !matches!(
                name.as_str(),
                "sid" | "session" | "key" | "code" | "auth" | "authorization" | "cookie" | "sig"
            )
            && self.text(&key) == key
            && self.text(&value) == value
            && self.text(pair) == pair
    }

    fn url(&self, text: &str) -> String {
        let clean = |part: &str| {
            let Some((path, query)) = part.split_once('?') else {
                return part.to_owned();
            };
            let keep = query
                .split('&')
                .filter(|pair| self.keep_query_pair(pair))
                .collect::<Vec<_>>();
            if keep.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{}", keep.join("&"))
            }
        };
        let cleaned = if let Some((head, fragment)) = text.split_once('#') {
            format!("{}#{}", clean(head), clean(fragment))
        } else {
            clean(text)
        };
        self.text(&cleaned)
    }

    pub fn apply(&self, value: &mut Value) {
        self.visit(value, "");
    }

    pub fn redact_keys(&self, value: &mut Value) {
        if let Some(fields) = value.as_object_mut() {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(key, value)| (self.text(&key), value))
                .collect();
        }
    }

    pub fn apply_unstructured(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.text(text),
            Value::Array(values) => values
                .iter_mut()
                .for_each(|item| self.apply_unstructured(item)),
            Value::Object(_) => {
                self.redact_keys(value);
                for item in value.as_object_mut().unwrap().values_mut() {
                    self.apply_unstructured(item);
                }
            }
            _ => {}
        }
    }

    fn visit(&self, value: &mut Value, field: &str) {
        match value {
            // These are schema values, including the screenshot path already redacted at creation.
            Value::String(_)
                if matches!(
                    field,
                    "rule"
                        | "rules_triggered"
                        | "severity"
                        | "status"
                        | "viewport"
                        | "theme"
                        | "screenshot"
                        | "mode"
                        | "kind"
                        | "engine"
                        | "poke_version"
                        | "schema_version"
                        | "openapi_scope"
                        | "started_at"
                ) => {}
            Value::String(text) if matches!(field, "final_url" | "path" | "href") => {
                *text = self.url(text)
            }
            Value::String(text) => *text = self.text(text),
            Value::Array(values) => values.iter_mut().for_each(|value| self.visit(value, field)),
            Value::Object(fields) => {
                for (field, value) in fields {
                    self.visit(value, field);
                }
            }
            _ => {}
        }
    }

    pub fn screenshot_name(&self, name: String) -> String {
        let redacted = self.text(&name);
        if redacted == name {
            redacted
        } else {
            // Keep the synthetic path independent of route IDs that include a setup value.
            use std::hash::{DefaultHasher, Hash, Hasher};
            let mut hash = DefaultHasher::new();
            name.hash(&mut hash);
            format!("{:016x}.png", hash.finish())
        }
    }
}

#[derive(Deserialize)]
#[serde(default)]
pub struct Timeouts {
    pub network_quiet_ms: u64,
    pub step_timeout_ms: u64,
    pub toast_window_ms: u64,
    pub max_run_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            network_quiet_ms: 300,
            step_timeout_ms: 10000,
            toast_window_ms: 1200,
            max_run_ms: 180_000,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default)]
pub struct Thresholds {
    pub savebar_clearance_px: f64,
    pub toolbar_shift_max_px: f64,
    pub control_height_delta_max_px: f64,
    pub header_align_delta_max_px: f64,
    pub search_gap_max_px: f64,
    pub cls_max_px: f64,
    pub check_css_layers: bool,
    pub require_theme_background: bool,
    pub required_layer_order: Vec<String>,
    pub toolbar_selectors: Vec<String>,
    pub surface_selectors: Vec<String>,
    pub legacy_selectors: Vec<String>,
    pub dist_dir: PathBuf,
    pub max_js_transfer_kb: Option<f64>,
    pub max_chunk_kb: Option<f64>,
    pub max_css_transfer_kb: Option<f64>,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            savebar_clearance_px: 16.0,
            toolbar_shift_max_px: 1.5,
            control_height_delta_max_px: 2.5,
            header_align_delta_max_px: 8.0,
            search_gap_max_px: 32.0,
            cls_max_px: 4.0,
            check_css_layers: false,
            require_theme_background: false,
            required_layer_order: Vec::new(),
            legacy_selectors: Vec::new(),
            toolbar_selectors: Vec::new(),
            surface_selectors: Vec::new(),
            dist_dir: PathBuf::new(),
            max_js_transfer_kb: None,
            max_chunk_kb: None,
            max_css_transfer_kb: None,
        }
    }
}

impl Thresholds {
    pub fn inspector_args(&self) -> Value {
        json!({
            "savebar_clearance_px": self.savebar_clearance_px,
            "toolbar_shift_max_px": self.toolbar_shift_max_px,
            "control_height_delta_max_px": self.control_height_delta_max_px,
            "header_align_delta_max_px": self.header_align_delta_max_px,
            "search_gap_max_px": self.search_gap_max_px,
            "check_css_layers": self.check_css_layers,
            "require_theme_background": self.require_theme_background,
            "required_layer_order": self.required_layer_order,
            "legacy_selectors": self.legacy_selectors,
            "toolbar_selectors": self.toolbar_selectors,
            "surface_selectors": self.surface_selectors,
        })
    }
}

#[derive(Clone, Default, Deserialize)]
pub struct Route {
    pub id: String,
    pub path: String,
    #[serde(default = "body_selector")]
    pub ready_selector: String,
    pub drawer_trigger: Option<String>,
    pub search_trigger: Option<String>,
    pub savebar_trigger: Option<String>,
    pub savebar_revert_trigger: Option<String>,
    #[serde(default)]
    pub escape_after_dirty: bool,
    pub second_drawer_trigger: Option<String>,
    pub chaos: Option<Chaos>,
    #[serde(default)]
    pub forbidden_initial_chunks: Vec<String>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MutationMethod {
    #[default]
    Post,
    Put,
    Patch,
    Delete,
}

impl MutationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

fn body_selector() -> String {
    "body".into()
}

impl Route {
    pub fn discovered(id: String, path: String) -> Self {
        Self {
            id,
            path,
            ready_selector: body_selector(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct Chaos {
    pub filter_trigger: Option<String>,
    pub filter_reset_trigger: Option<String>,
    pub filter_api_pattern: Option<String>,
    pub auth_trigger: Option<String>,
    pub auth_api_pattern: Option<String>,
    pub refresh_trigger: Option<String>,
    pub mutate_trigger: Option<String>,
    pub mutate_api_pattern: Option<String>,
    #[serde(default)]
    pub mutate_method: MutationMethod,
    pub touch_trigger: Option<String>,
    pub touch_popover: Option<String>,
    pub touch_row_marker: Option<String>,
    pub focus_selector: Option<String>,
}

pub fn dimensions(viewport: &str) -> Result<(u32, u32)> {
    let (width, height) = viewport
        .split_once('x')
        .context("viewport must be WIDTHxHEIGHT")?;
    let (width, height) = (width.parse()?, height.parse()?);
    ensure!(
        (1..=10000).contains(&width) && (1..=10000).contains(&height),
        "invalid viewport: {viewport}"
    );
    Ok((width, height))
}

fn viewports() -> Vec<String> {
    vec!["1440x900".into(), "360x800".into()]
}
fn themes() -> Vec<String> {
    vec!["dark".into()]
}

impl Config {
    pub fn for_url(url: String) -> Result<Self> {
        let base = parse_base(&url)?;
        Ok(Self {
            name: base.host_str().unwrap_or_default().into(),
            base_url: base.into(),
            viewports: viewports(),
            themes: themes(),
            timeouts: Timeouts::default(),
            thresholds: Thresholds::default(),
            routes: Vec::new(),
            setup: None,
            shared: SharedConfig::default(),
        })
    }

    pub fn read(path: &Path, base: Option<String>) -> Result<Self> {
        let mut config: Self = read_toml(path)?;
        config.shared.validate(path)?;
        if let Some(base) = base {
            config.base_url = base;
        }
        let base = parse_base(&config.base_url)?;
        ensure!(
            !config.viewports.is_empty() && !config.themes.is_empty(),
            "viewports and themes must be nonempty"
        );
        ensure!(
            config.timeouts.step_timeout_ms > config.timeouts.network_quiet_ms,
            "step_timeout_ms must exceed network_quiet_ms"
        );
        for (name, value) in [
            ("max_js_transfer_kb", config.thresholds.max_js_transfer_kb),
            ("max_chunk_kb", config.thresholds.max_chunk_kb),
            ("max_css_transfer_kb", config.thresholds.max_css_transfer_kb),
        ] {
            ensure!(
                value.is_none_or(|value| value.is_finite() && value >= 0.0),
                "thresholds.{name} must be a nonnegative finite number"
            );
        }
        routes::validate(&config.routes, &base)?;
        for viewport in &config.viewports {
            dimensions(viewport)?;
        }
        for theme in &config.themes {
            ensure!(
                matches!(theme.as_str(), "light" | "dark"),
                "invalid theme: {theme}"
            );
        }
        let dist = &mut config.thresholds.dist_dir;
        if !dist.as_os_str().is_empty() && dist.is_relative() {
            *dist = path.parent().unwrap_or(Path::new(".")).join(&dist);
        }
        Ok(config)
    }

    pub fn url(&self, route: &Route) -> Result<String> {
        Ok(Url::parse(&self.base_url)?.join(&route.path)?.into())
    }
}

pub fn parse_base(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none(),
        "base URL must use HTTP or HTTPS without embedded credentials"
    );
    Ok(url)
}

pub fn route_path(url: &Url) -> String {
    url[url::Position::BeforePath..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_masks_literal_decoded_and_percent_encoded_values() {
        let redactions = Redactions::new(
            [
                "synthetic%2Bmarker".to_owned(),
                "synthetic space/marker".to_owned(),
            ]
            .iter(),
        );
        let mut data = json!({
            "title": "synthetic%20space%2Fmarker synthetic+space%2fmarker synthetic+marker",
            "final_url": "https://example.test/a?opaque=synthetic%20space%2Fmarker&keep=1#/panel?access_token=new&tab=kept",
        });
        redactions.apply(&mut data);
        assert_eq!(data["title"], "[REDACTED] [REDACTED] [REDACTED]");
        assert_eq!(
            data["final_url"],
            "https://example.test/a?keep=1#/panel?tab=kept"
        );
    }

    #[test]
    fn masks_encoded_byte_spans_without_rewriting_surrounding_text() {
        let mut redactions = Redactions::default();
        for secret in ["Már+/=", "token value+/=", "encoded ABC"] {
            redactions.insert(secret);
        }
        for spelling in [
            "Már+%2F=",
            "%4d%c3%A1r%2b%2F%3D",
            "M%C3%A1r%2B/=",
            "token+value%2b%2F=",
            "token%20value+/=",
            "%65ncoded+%41B%43",
        ] {
            let input = format!("before%FF/{spelling}/after%2f+!");
            assert_eq!(
                redactions.text(&input),
                "before%FF/[REDACTED]/after%2f+!",
                "{spelling}"
            );
        }
    }

    #[test]
    fn extracts_json_values_from_both_decodings_with_bounded_reparsing() {
        let wrap = |text| json!({"session":text}).to_string();
        let mut text = "depth-bound-marker".to_owned();
        for _ in 0..5 {
            text = wrap(text);
        }
        let setup = Setup {
            local_storage: BTreeMap::from([
                (
                    "form".into(),
                    "%7B%22access_token%22%3A+%22FormMarkerR2%22%7D".into(),
                ),
                ("nested".into(), wrap(wrap("JsonStringR2".into()))),
                ("deep".into(), text),
            ]),
            cookies: vec![Cookie {
                name: "session".into(),
                value: "%7B%22nonce%22%3A%22literal+plus%22%7D".into(),
            }],
            ..Setup::default()
        };
        let redactions = setup.redactions();
        assert_eq!(
            redactions
                .text("FormMarkerR2 JsonStringR2 literal+plus literal plus depth-bound-marker"),
            "[REDACTED] [REDACTED] [REDACTED] [REDACTED] depth-bound-marker"
        );
        assert!(redactions.values().contains("literal+plus"));
        assert!(redactions.values().contains("literal plus"));
    }

    #[test]
    fn setup_masks_json_values_without_changing_report_enums() {
        let setup = Setup {
            local_storage: BTreeMap::from([
                ("simple".into(), "q7p".into()),
                (
                    "object".into(),
                    r#"{"nested":[{"access_token":"x9v"}]}"#.into(),
                ),
                ("enum".into(), "error".into()),
                ("scope".into(), "partial".into()),
                ("theme".into(), "dark".into()),
            ]),
            cookies: vec![Cookie {
                name: "session".into(),
                value: "%7B%22nested%22%3A%22c8z%22%7D".into(),
            }],
            ..Setup::default()
        };
        let mut data = json!({
            "rule":"console_or_csp_error", "severity":"error", "status":"error",
            "theme":"dark", "openapi_scope":"partial", "rules_triggered":["console_or_csp_error"],
            "screenshot":"screenshots/dark.png", "actual":"q7p x9v c8z error partial dark",
        });
        let mut expected = data.clone();
        expected["actual"] = json!(["[REDACTED]"; 6].join(" "));
        setup.redactions().apply(&mut data);
        assert_eq!(data, expected);
    }

    #[test]
    fn parses_fixture_and_override() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/buggy.poke.toml");
        let config = Config::read(&fixture, Some("http://localhost:4211/".into())).unwrap();
        assert_eq!(
            config.url(&config.routes[0]).unwrap(),
            "http://localhost:4211/buggy"
        );
        assert_eq!(dimensions(&config.viewports[1]).unwrap(), (360, 800));
        assert_eq!(config.timeouts.network_quiet_ms, 300);
        assert_eq!(config.timeouts.max_run_ms, 180_000);
        assert!(
            config.routes[0]
                .chaos
                .as_ref()
                .unwrap()
                .touch_popover
                .is_some()
        );
        assert!(dimensions("360x0").is_err());
    }
}
