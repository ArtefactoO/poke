use crate::config::MutationMethod;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tokio::{
    net::TcpStream,
    time::{Duration, Instant, timeout_at},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};
use url::{Origin, Position, Url};

pub const LAYOUT: &str = include_str!("../inspectors/layout.js");
pub const CHAOS: &str = include_str!("../inspectors/chaos.js");
pub const AXE: &str = include_str!("../inspectors/axe.min.js");

const BODY_READ_OBSERVER: &str = r#"
(() => {
    let pending = 0;
    Object.defineProperty(window, '__pokePendingBodyReads', {get: () => pending});
    for (const name of ['json', 'text', 'arrayBuffer', 'blob', 'bytes']) {
        const read = Response.prototype[name];
        if (typeof read !== 'function') continue;
        Response.prototype[name] = function (...args) {
            const result = Reflect.apply(read, this, args);
            pending++;
            return result.finally(() => { pending--; });
        };
    }
})();
"#;

const READ_ONLY_SCRIPT: &str = r#"
    Object.defineProperty(window, 'open', {value: () => null});
    addEventListener('click', event => {
        const anchor = event.composedPath().find(node => node.matches?.('a[href], area[href]'));
        if (!anchor) return;
        const target = anchor.getAttribute('target') ?? document.querySelector('base[target]')?.target;
        if (target && target.toLowerCase() !== '_self') {
            event.preventDefault();
            event.stopImmediatePropagation();
        }
    }, true);
    addEventListener('submit', event => event.preventDefault(), true);
    HTMLFormElement.prototype.submit = function () {};
"#;

const FETCH_MODE_BINDING: &str = "__pokeReportNoCors";
// Chromium omits Sec-Fetch-Mode from requests fulfilled before entering its network stack.
const FETCH_MODE_OBSERVER: &str = r#"
(() => {
    if (window !== window.top) return;
    const fetch = window.fetch;
    const report = window.__pokeReportNoCors;
    window.fetch = function (input, init) {
        try {
            const request = input instanceof Request ? input : null;
            if ((init?.mode ?? request?.mode) === 'no-cors') {
                const url = new URL(request ? request.url : input, document.baseURI);
                url.hash = '';
                report(JSON.stringify([url.href, String(init?.method ?? request?.method ?? 'GET').toUpperCase()]));
            }
        } catch {}
        return Reflect.apply(fetch, this, arguments);
    };
})();
"#;

#[derive(Default)]
struct Session {
    requests: HashMap<String, InFlight>,
    last_network: Option<Instant>,
    request_count: usize,
    api_calls: BTreeMap<String, CallStats>,
    sse_streams: BTreeMap<String, CallStats>,
    broken_assets: BTreeSet<(String, String, String)>,
    bundle: BundleTransfer,
    poke_blocked_ids: HashSet<String>,
    poke_blocked_urls: BTreeSet<String>,
    page_origin: Option<Origin>,
    read_only_origin: Option<Origin>,
    main_frame_id: String,
    main_loader_id: String,
    loaded: Option<String>,
    http_errors: HashMap<String, HttpFailure>,
    fault: Option<Fault>,
    console: Vec<String>,
    exceptions: Vec<String>,
}

impl Session {
    fn main_document(&mut self, loader: &str) {
        if loader.is_empty() || self.main_loader_id == loader {
            return;
        }
        self.main_loader_id = loader.to_owned();
        self.loaded = None;
        self.requests
            .retain(|_, request| request.loader_id == loader);
        self.last_network = Some(Instant::now());
        self.request_count = 0;
        self.api_calls.clear();
        self.sse_streams.clear();
        self.broken_assets.clear();
        self.bundle = BundleTransfer::default();
        self.console.clear();
        self.exceptions.clear();
    }
}

#[derive(Default)]
struct BundleTransfer {
    js_bytes: f64,
    js_bytes_by_chunk: BTreeMap<String, f64>,
    loaded_script_paths: BTreeSet<String>,
    css_bytes: f64,
    js_decoded_bytes: u64,
    css_decoded_bytes: u64,
    largest_script_bytes: f64,
}

impl BundleTransfer {
    fn record(&mut self, request: &InFlight, bytes: f64) {
        match request.kind.as_str() {
            "Script" => {
                self.js_bytes += bytes;
                self.js_decoded_bytes += request.decoded_body_bytes;
                if matches!(request.status, Some(200..=299 | 304)) {
                    self.largest_script_bytes = self.largest_script_bytes.max(bytes);
                    if let Some(path) = request.path.strip_prefix('/') {
                        self.loaded_script_paths.insert(path.to_owned());
                        *self
                            .js_bytes_by_chunk
                            .entry(normalized_chunk(path))
                            .or_default() += bytes;
                    }
                }
            }
            "Stylesheet" => {
                self.css_bytes += bytes;
                self.css_decoded_bytes += request.decoded_body_bytes;
            }
            _ => {}
        }
    }

    fn metrics(&self) -> Value {
        let kb = |bytes: f64| (bytes * 10.0 / 1024.0).round() / 10.0;
        json!({
            "js_transfer_kb": kb(self.js_bytes),
            "css_transfer_kb": kb(self.css_bytes),
            "js_decoded_kb": kb(self.js_decoded_bytes as f64),
            "css_decoded_kb": kb(self.css_decoded_bytes as f64),
            "max_chunk_kb": kb(self.largest_script_bytes),
            "loaded_js_chunks": self.js_bytes_by_chunk.keys().collect::<Vec<_>>(),
            "js_chunk_transfer_bytes": self.js_bytes_by_chunk.iter()
                .map(|(chunk, bytes)| json!({"chunk":chunk, "bytes":bytes})).collect::<Vec<_>>(),
        })
    }
}

pub fn normalized_chunk(path: &str) -> String {
    let path = path.trim_start_matches('/');
    let Some((stem, ext @ ("js" | "mjs"))) = path.rsplit_once('.') else {
        return path.to_owned();
    };
    if let Some((name, suffix)) = stem.rsplit_once('-')
        && suffix.len() >= 8
        && suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return format!("{name}.{ext}");
    }
    let cut = stem.len().saturating_sub(9);
    if stem
        .get(cut..)
        .and_then(|suffix| suffix.strip_prefix('-'))
        .is_some_and(is_vite_hash)
    {
        return format!("{}.{ext}", &stem[..cut]);
    }
    path.to_owned()
}

fn is_vite_hash(suffix: &str) -> bool {
    let bytes = suffix.as_bytes();
    if bytes.len() != 8
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }

    let stem = if bytes.last().is_some_and(u8::is_ascii_digit) {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    if stem.iter().all(u8::is_ascii_alphabetic) {
        let boundaries = stem
            .windows(2)
            .enumerate()
            .filter_map(|(i, pair)| {
                let split = pair[1].is_ascii_uppercase()
                    && (pair[0].is_ascii_lowercase()
                        || (i > 0 && stem.get(i + 2).is_some_and(u8::is_ascii_lowercase)));
                split.then_some(i + 1)
            })
            .chain(std::iter::once(stem.len()));
        let mut start = 0;
        let mut has_word = false;
        let readable = boundaries.into_iter().all(|end| {
            let first = start == 0;
            let word = &stem[start..end];
            start = end;
            if word.len() >= 2 && word.iter().all(u8::is_ascii_uppercase) {
                return true;
            }
            let wordlike = word.len() >= if first { 2 } else { 3 }
                && word.iter().any(|b| {
                    matches!(
                        b.to_ascii_lowercase(),
                        b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
                    )
                });
            has_word |= wordlike;
            wordlike
        });
        if readable && has_word {
            return false;
        }
    }

    bytes.iter().all(u8::is_ascii_hexdigit)
        || bytes.iter().any(u8::is_ascii_digit)
        || (bytes.iter().any(u8::is_ascii_uppercase) && bytes.iter().any(u8::is_ascii_lowercase))
}

#[derive(Default)]
struct InFlight {
    loader_id: String,
    method: String,
    path: String,
    endpoint: String,
    kind: String,
    status: Option<u64>,
    mime: String,
    content_length: Option<u64>,
    encoded_body_bytes: u64,
    decoded_body_bytes: u64,
    grace_deadline: Option<Instant>,
    fault_active: bool,
}

#[derive(Default, serde::Serialize)]
struct CallStats {
    count: usize,
    statuses: BTreeSet<u64>,
}

fn api(kind: &str) -> bool {
    matches!(kind, "Fetch" | "XHR")
}

fn static_asset(kind: &str) -> bool {
    matches!(kind, "Stylesheet" | "Script" | "Font" | "Image")
}

pub fn sanitized_path(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map_or_else(|| "<non-HTTP URL>".into(), |url| url.path().to_owned())
}

fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|part| {
            let uuid = part.len() == 36
                && part.bytes().enumerate().all(|(index, ch)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        ch == b'-'
                    } else {
                        ch.is_ascii_hexdigit()
                    }
                });
            if uuid || (!part.is_empty() && part.bytes().all(|ch| ch.is_ascii_digit())) {
                ":id"
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn cross_origin(value: &str, page_origin: Option<&Origin>) -> bool {
    Url::parse(value).is_ok_and(|url| page_origin.is_some_and(|origin| url.origin() != *origin))
}

fn is_mutation(method: Option<&str>) -> bool {
    matches!(method, Some("POST" | "PUT" | "PATCH" | "DELETE"))
}

fn header<'a>(headers: &'a Value, name: &str) -> Option<&'a str> {
    headers
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))?
        .1
        .as_str()
}

fn is_sse(response: &Value) -> bool {
    [
        response["mimeType"].as_str(),
        header(&response["headers"], "Content-Type"),
    ]
    .into_iter()
    .flatten()
    .any(|value| {
        value
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("text/event-stream")
    })
}

fn content_length(response: &Value) -> Option<u64> {
    let headers = &response["headers"];
    if is_sse(response) || header(headers, "Transfer-Encoding").is_some() {
        return None;
    }
    header(headers, "Content-Length")?.trim().parse().ok()
}

struct FaultPattern {
    target: String,
    path_only: bool,
}

impl FaultPattern {
    fn new(pattern: &str) -> Result<Self> {
        let path_only = pattern.starts_with('/');
        let absolute = pattern.starts_with("http://") || pattern.starts_with("https://");
        ensure!(
            path_only || absolute || pattern.contains('*'),
            "API pattern must be a path, HTTP(S) URL, or explicit glob: {pattern}"
        );
        let target = if absolute && !pattern.contains('*') {
            Url::parse(pattern)?.to_string()
        } else {
            pattern.to_owned()
        };
        Ok(Self { target, path_only })
    }

    fn matches(&self, request_url: &str) -> bool {
        let Ok(url) = Url::parse(request_url) else {
            return false;
        };
        let request = if self.path_only {
            if self.target.contains(['?', '#']) {
                &url[Position::BeforePath..]
            } else {
                url.path()
            }
        } else {
            url.as_str()
        };
        if !self.target.contains('*') {
            return request.strip_prefix(&self.target).is_some_and(|tail| {
                self.target.ends_with('/') || tail.is_empty() || tail.starts_with(['/', '?', '#'])
            });
        }

        let mut pieces = self.target.split('*');
        let Some(rest) = request.strip_prefix(pieces.next().unwrap_or_default()) else {
            return false;
        };
        let Some(mut middle) = rest.strip_suffix(pieces.next_back().unwrap_or_default()) else {
            return false;
        };
        for part in pieces {
            let Some((_, tail)) = middle.split_once(part) else {
                return false;
            };
            middle = tail;
        }
        true
    }

    fn cdp_patterns(&self) -> Vec<Value> {
        let escaped = self.target.replace('\\', "\\\\").replace('?', "\\?");
        let prefix = if self.path_only {
            format!("*{escaped}")
        } else {
            escaped
        };
        let globs = if self.target.contains('*') {
            if self.path_only && !self.target.contains(['?', '#']) {
                vec![format!("{prefix}*")]
            } else {
                vec![prefix]
            }
        } else if self.target.ends_with('/') {
            vec![format!("{prefix}*")]
        } else {
            vec![
                prefix.clone(),
                format!("{prefix}/*"),
                format!(r"{prefix}\?*"),
                format!("{prefix}#*"),
            ]
        };
        globs
            .into_iter()
            .map(|pattern| json!({"urlPattern":pattern, "requestStage":"Request"}))
            .collect()
    }
}

pub struct HttpFailure {
    pub status: u64,
    pub url: String,
}

#[derive(Clone, Copy)]
pub enum FaultAction {
    Status(u16),
    DelayFirst(Duration),
}

#[derive(Clone, Copy)]
pub enum FaultMethod {
    Get,
    Mutation(MutationMethod),
}

impl FaultMethod {
    fn matches(self, method: Option<&str>) -> bool {
        match self {
            Self::Get => method == Some("GET"),
            Self::Mutation(expected) => method == Some(expected.as_str()),
        }
    }
}

type RequestKey = (String, String);

struct Delivery {
    request: RequestKey,
    acknowledged: bool,
    received: bool,
}

pub struct FaultResult {
    pub confirmed: usize,
    pub opaque: bool,
    pub other_method: Option<String>,
}

struct Fault {
    pattern: FaultPattern,
    opaque: bool,
    opaque_requests: HashSet<RequestKey>,
    claimed_requests: HashSet<RequestKey>,
    other_method: Option<String>,
    action: FaultAction,
    method: FaultMethod,
    armed: bool,
    claimed: usize,
    deliveries: HashMap<String, Delivery>,
    delayed_request: Option<Value>,
}

impl Fault {
    fn confirmed(&self) -> usize {
        self.deliveries
            .values()
            .filter(|delivery| {
                delivery.acknowledged
                    && delivery.received
                    && !self.opaque_requests.contains(&delivery.request)
            })
            .count()
    }
}

struct DelayedResponse {
    session: String,
    network_id: Option<String>,
    request: Value,
    due: Instant,
}

enum Frame {
    Reply(u64, Value),
    Event(Value),
    Ignore,
}

fn frame(message: Message) -> Result<Frame> {
    match message {
        Message::Text(text) => {
            let value: Value = serde_json::from_str(text.as_str())?;
            if let Some(id) = value["id"].as_u64() {
                Ok(Frame::Reply(id, value))
            } else if value["method"].is_string() {
                Ok(Frame::Event(value))
            } else {
                bail!("malformed CDP frame");
            }
        }
        Message::Close(_) => bail!("Chrome closed the CDP connection"),
        _ => Ok(Frame::Ignore),
    }
}

struct ExploreGuard {
    context: String,
    origin: Origin,
    creating_target: bool,
    parked: HashMap<String, String>,
}

pub struct Cdp {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    sessions: HashMap<String, Session>,
    interception_replies: HashMap<u64, Option<(String, String)>>,
    delayed: Option<DelayedResponse>,
    explore: Option<ExploreGuard>,
    pub budget: Duration,
    quiet: Duration,
}

impl Cdp {
    pub async fn connect(endpoint: &str, budget: Duration, quiet: Duration) -> Result<Self> {
        let (socket, _) = tokio::time::timeout(budget, connect_async(endpoint)).await??;
        Ok(Self {
            socket,
            budget,
            quiet,
            next_id: 0,
            sessions: HashMap::new(),
            interception_replies: HashMap::new(),
            delayed: None,
            explore: None,
        })
    }

    async fn send(&mut self, session: Option<&str>, method: &str, params: Value) -> Result<u64> {
        self.next_id += 1;
        let id = self.next_id;
        let mut value = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            value["sessionId"] = json!(session);
        }
        self.socket.send(Message::text(value.to_string())).await?;
        Ok(id)
    }

    async fn receive(&mut self) -> Result<Option<(u64, Value)>> {
        let message = if let Some(delayed) = &self.delayed {
            tokio::select! {
                message = self.socket.next() => message,
                _ = tokio::time::sleep_until(delayed.due) => {
                    let delayed = self.delayed.take().expect("pending delayed response");
                    self.reply_to_pause(&delayed.session, "Fetch.continueRequest",
                        json!({"requestId": delayed.request}), delayed.network_id).await?;
                    return Ok(None);
                }
            }
        } else {
            self.socket.next().await
        };
        match frame(message.context("CDP connection ended")??)? {
            Frame::Reply(id, value) if self.interception_replies.contains_key(&id) => {
                let counted = self.interception_replies.remove(&id).unwrap();
                if let Some((session_id, request_id)) = counted {
                    if let Some(delivery) = self
                        .sessions
                        .get_mut(&session_id)
                        .and_then(|state| state.fault.as_mut())
                        .and_then(|fault| fault.deliveries.get_mut(&request_id))
                    {
                        delivery.acknowledged = value["error"].is_null();
                    }
                } else {
                    ensure!(
                        value["error"].is_null(),
                        "Fetch reply error: {}",
                        value["error"]
                    );
                }
            }
            Frame::Reply(id, value) => return Ok(Some((id, value))),
            Frame::Event(value) => self.event(value).await?,
            Frame::Ignore => {}
        }
        Ok(None)
    }

    async fn event(&mut self, value: Value) -> Result<()> {
        let session_id = value["sessionId"].as_str().unwrap_or_default();
        let method = value["method"].as_str().unwrap_or_default();
        let p = &value["params"];
        if method == "Target.attachedToTarget"
            && let Some(guard) = &mut self.explore
            && p["targetInfo"]["type"] == "page"
            && p["targetInfo"]["browserContextId"] == guard.context
        {
            let target = required_str(&p["targetInfo"], "targetId")?;
            if guard.creating_target && p["targetInfo"]["openerId"].is_null() {
                guard
                    .parked
                    .insert(target.to_owned(), required_str(p, "sessionId")?.to_owned());
            } else {
                self.send(None, "Target.closeTarget", json!({"targetId":target}))
                    .await?;
            }
            return Ok(());
        }
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Ok(());
        };
        if method == "Inspector.targetCrashed" {
            bail!("Chromium target crashed: {p}");
        }
        match method {
            "Network.requestWillBeSent" => {
                let kind = p["type"].as_str().unwrap_or("Other");
                let loader_id = p["loaderId"].as_str().unwrap_or_default();
                if kind == "Document" && p["frameId"] == session.main_frame_id {
                    session.main_document(loader_id);
                }
                if kind != "WebSocket" {
                    let method = required_str(&p["request"], "method")?.to_owned();
                    let path = sanitized_path(required_str(&p["request"], "url")?);
                    let endpoint = format!("{method} {}", normalize_path(&path));
                    let id = required_str(p, "requestId")?.to_owned();
                    if let Some(previous) = session.requests.get(&id)
                        && api(&previous.kind)
                        && let Some(status) = p["redirectResponse"]["status"].as_u64()
                    {
                        session
                            .api_calls
                            .entry(previous.endpoint.clone())
                            .or_default()
                            .statuses
                            .insert(status);
                    }
                    session.request_count += 1;
                    if api(kind) {
                        session.api_calls.entry(endpoint.clone()).or_default().count += 1;
                    }
                    session.requests.insert(
                        id,
                        InFlight {
                            loader_id: loader_id.to_owned(),
                            method,
                            path,
                            endpoint,
                            kind: kind.to_owned(),
                            fault_active: session.fault.is_some(),
                            ..InFlight::default()
                        },
                    );
                    if kind != "EventSource" {
                        session.last_network = Some(Instant::now());
                    }
                }
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                let id = required_str(p, "requestId")?;
                let poke_blocked = session.poke_blocked_ids.remove(id);
                if let Some(request) = session.requests.remove(id) {
                    if method == "Network.loadingFinished"
                        && !poke_blocked
                        && request.loader_id == session.main_loader_id
                        && !request.loader_id.is_empty()
                        && request.status.is_some()
                        && let Some(bytes) = p["encodedDataLength"].as_f64().filter(|n| *n >= 0.0)
                    {
                        session.bundle.record(&request, bytes);
                    }
                    let kind = p["type"].as_str().unwrap_or(&request.kind);
                    if method == "Network.loadingFailed"
                        && !poke_blocked
                        && p["canceled"] != true
                        && !request.fault_active
                        && session.fault.is_none()
                        && static_asset(kind)
                        && request.status.is_none_or(|status| status < 400)
                    {
                        session.broken_assets.insert((
                            kind.to_owned(),
                            request.path,
                            p["errorText"]
                                .as_str()
                                .unwrap_or("loading failed")
                                .to_owned(),
                        ));
                    }
                    if kind != "EventSource" {
                        session.last_network = Some(Instant::now());
                    }
                }
            }
            "Network.dataReceived" => {
                let id = required_str(p, "requestId")?;
                if let Some(request) = session.requests.get_mut(id)
                    && request.kind != "EventSource"
                {
                    request.encoded_body_bytes += p["encodedDataLength"].as_u64().unwrap_or(0);
                    let decoded = p["dataLength"].as_u64().unwrap_or(0);
                    request.decoded_body_bytes += decoded;
                    if decoded > 0 {
                        request.grace_deadline = None;
                        session.last_network = Some(Instant::now());
                    }
                    if request
                        .content_length
                        .is_some_and(|length| request.encoded_body_bytes >= length)
                    {
                        session.requests.remove(id);
                    }
                }
            }
            "Page.frameNavigated" if p["frame"]["parentId"].is_null() => {
                session.main_frame_id = required_str(&p["frame"], "id")?.to_owned();
                session.main_document(p["frame"]["loaderId"].as_str().unwrap_or_default());
                session.page_origin = p["frame"]["url"]
                    .as_str()
                    .and_then(|url| Url::parse(url).ok())
                    .map(|url| url.origin());
            }
            "Network.responseReceived" => {
                let request = required_str(p, "requestId")?;
                let response = &p["response"];
                let status = response["status"].as_u64().filter(|n| *n >= 100);
                if let Some(status) = status {
                    if let Some(fault) = &mut session.fault
                        && let Some(delivery) = fault.deliveries.get_mut(request)
                    {
                        delivery.received = match fault.action {
                            FaultAction::Status(injected) => status == u64::from(injected),
                            FaultAction::DelayFirst(_) => (200..300).contains(&status),
                        };
                    }
                    let sse = is_sse(response);
                    if let Some(pending) = session.requests.get_mut(request) {
                        let kind = p["type"].as_str().unwrap_or(&pending.kind).to_owned();
                        if api(&kind) {
                            let stats = session
                                .api_calls
                                .entry(pending.endpoint.clone())
                                .or_default();
                            stats.count += usize::from(!api(&pending.kind));
                            stats.statuses.insert(status);
                        }
                        if sse {
                            let stats = session
                                .sse_streams
                                .entry(pending.endpoint.clone())
                                .or_default();
                            stats.count += 1;
                            stats.statuses.insert(status);
                        }
                        if status >= 400
                            && !pending.fault_active
                            && session.fault.is_none()
                            && static_asset(&kind)
                        {
                            session.broken_assets.insert((
                                kind.clone(),
                                pending.path.clone(),
                                format!("HTTP {status}"),
                            ));
                        }
                        pending.kind = kind;
                        pending.status = Some(status);
                        pending.mime = response["mimeType"]
                            .as_str()
                            .filter(|mime| !mime.is_empty())
                            .or_else(|| header(&response["headers"], "Content-Type"))
                            .unwrap_or_default()
                            .to_owned();
                        if api(&pending.kind) && is_mutation(Some(&pending.method)) {
                            pending.content_length = content_length(response);
                            if pending.content_length.is_some()
                                && header(&response["headers"], "Cache-Control").is_some_and(
                                    |value| {
                                        value.split(',').any(|directive| {
                                            directive.trim().eq_ignore_ascii_case("no-store")
                                        })
                                    },
                                )
                            {
                                // Chromium can defer pulling an unread no-store body.
                                pending.grace_deadline =
                                    Some(Instant::now() + Duration::from_millis(250));
                            }
                        }
                        if pending.kind != "EventSource" {
                            session.last_network = Some(Instant::now());
                        }
                        if sse || pending.content_length == Some(0) {
                            session.requests.remove(request);
                        }
                    }
                    if status >= 400
                        && p["type"] == "Document"
                        && p["frameId"] == session.main_frame_id
                    {
                        session.http_errors.insert(
                            required_str(p, "loaderId")?.to_owned(),
                            HttpFailure {
                                status,
                                url: sanitized_path(required_str(response, "url")?),
                            },
                        );
                    }
                }
            }
            "Page.lifecycleEvent"
                if p["name"] == "DOMContentLoaded"
                    && p["frameId"] == session.main_frame_id
                    && p["loaderId"] == session.main_loader_id =>
            {
                session.loaded = p["loaderId"].as_str().map(str::to_owned);
            }
            "Runtime.bindingCalled" if p["name"] == FETCH_MODE_BINDING => {
                if let Some(fault) = &mut session.fault
                    && (fault.armed || fault.claimed > 0)
                    && let Some(key) = p["payload"]
                        .as_str()
                        .and_then(|payload| serde_json::from_str::<RequestKey>(payload).ok())
                    && fault.method.matches(Some(&key.1))
                    && fault.pattern.matches(&key.0)
                    && cross_origin(&key.0, session.page_origin.as_ref())
                {
                    fault.opaque |= fault.claimed_requests.contains(&key);
                    fault.opaque_requests.insert(key);
                }
            }
            "Runtime.consoleAPICalled" if p["type"] == "error" => {
                let args = p["args"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|arg| {
                        arg["value"]
                            .as_str()
                            .or(arg["description"].as_str())
                            .map(str::to_owned)
                            .unwrap_or_else(|| arg["value"].to_string())
                    })
                    .collect::<Vec<_>>();
                let message = args.join(" ");
                let blocked = message.contains("ERR_BLOCKED_BY_CLIENT.Inspector")
                    && args.iter().any(|arg| {
                        Url::parse(arg).is_ok_and(|mut url| {
                            url.set_fragment(None);
                            session.poke_blocked_urls.contains(url.as_str())
                        })
                    });
                if !blocked {
                    session.console.push(message);
                }
            }
            "Runtime.exceptionThrown" => {
                let details = &p["exceptionDetails"];
                session.exceptions.push(
                    details["exception"]["description"]
                        .as_str()
                        .or(details["text"].as_str())
                        .unwrap_or("Uncaught exception")
                        .to_owned(),
                );
            }
            "Fetch.requestPaused" => self.request_paused(session_id, p).await?,
            _ => {}
        }
        Ok(())
    }

    async fn reply_to_pause(
        &mut self,
        session: &str,
        method: &str,
        params: Value,
        network_id: Option<String>,
    ) -> Result<()> {
        let id = self.send(Some(session), method, params).await?;
        self.interception_replies.insert(
            id,
            network_id.map(|request_id| (session.to_owned(), request_id)),
        );
        Ok(())
    }

    async fn request_paused(&mut self, session: &str, p: &Value) -> Result<()> {
        let request = &p["requestId"];
        let mut params = json!({"requestId": request});
        let mut method = "Fetch.continueRequest";
        let mut count = None;
        let network_id = p["networkId"].as_str().map(str::to_owned);
        let state = self.sessions.get_mut(session).context("unknown session")?;
        let response_stage =
            !p["responseStatusCode"].is_null() || !p["responseErrorReason"].is_null();
        let url = Url::parse(required_str(&p["request"], "url")?).ok();
        let external = state
            .read_only_origin
            .as_ref()
            .is_some_and(|origin| url.as_ref().is_none_or(|url| url.origin() != *origin));
        if state.read_only_origin.is_some()
            && (!matches!(
                p["request"]["method"].as_str(),
                Some("GET" | "HEAD" | "OPTIONS")
            ) || external)
        {
            if let Some(id) = network_id {
                state.poke_blocked_ids.insert(id);
            }
            if external && let Some(mut url) = url {
                url.set_fragment(None);
                state.poke_blocked_urls.insert(url.into());
            }
            params["errorReason"] = json!("BlockedByClient");
            return self
                .reply_to_pause(session, "Fetch.failRequest", params, None)
                .await;
        }
        if let Some(fault) = &mut state.fault {
            if response_stage {
                if let FaultAction::DelayFirst(delay) = fault.action
                    && fault.delayed_request.as_ref() == Some(request)
                {
                    fault.delayed_request = None;
                    self.delayed = Some(DelayedResponse {
                        session: session.to_owned(),
                        network_id,
                        request: request.clone(),
                        due: Instant::now() + delay,
                    });
                    return Ok(());
                }
            } else if fault.armed
                && p["frameId"] == state.main_frame_id
                && p["request"]["url"]
                    .as_str()
                    .is_some_and(|url| fault.pattern.matches(url))
            {
                let request_method = p["request"]["method"].as_str();
                if !fault.method.matches(request_method) {
                    if matches!(fault.method, FaultMethod::Mutation(_))
                        && let Some(other) = request_method.filter(|_| is_mutation(request_method))
                    {
                        fault.other_method.get_or_insert_with(|| other.to_owned());
                    }
                    return self.reply_to_pause(session, method, params, None).await;
                }
                let request_headers = &p["request"]["headers"];
                let key = (
                    required_str(&p["request"], "url")?
                        .split('#')
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                    required_str(&p["request"], "method")?.to_owned(),
                );
                if header(request_headers, "Sec-Fetch-Mode")
                    .is_some_and(|mode| mode.eq_ignore_ascii_case("no-cors"))
                    && cross_origin(&key.0, state.page_origin.as_ref())
                {
                    fault.opaque_requests.insert(key.clone());
                }
                fault.opaque |= fault.opaque_requests.contains(&key);
                fault.armed = false;
                fault.claimed += 1;
                fault.claimed_requests.insert(key.clone());
                if let Some(id) = &network_id {
                    fault.deliveries.insert(
                        id.clone(),
                        Delivery {
                            request: key,
                            acknowledged: false,
                            received: false,
                        },
                    );
                }
                match fault.action {
                    FaultAction::Status(status) => {
                        method = "Fetch.fulfillRequest";
                        params["responseCode"] = json!(status);
                        let mut headers =
                            vec![json!({"name":"Content-Type", "value":"application/json"})];
                        if let Some(origin) = header(request_headers, "Origin") {
                            headers.push(
                                json!({"name":"Access-Control-Allow-Origin", "value":origin}),
                            );
                            headers.push(
                                json!({"name":"Access-Control-Allow-Credentials", "value":"true"}),
                            );
                        }
                        params["responseHeaders"] = json!(headers);
                        params["body"] = json!(
                            STANDARD
                                .encode(json!({"error": format!("injected_{status}")}).to_string())
                        );
                        count = network_id;
                    }
                    FaultAction::DelayFirst(_) if fault.claimed == 1 => {
                        fault.delayed_request = Some(request.clone());
                        params["interceptResponse"] = json!(true);
                    }
                    FaultAction::DelayFirst(_) => count = network_id,
                }
            }
        }
        self.reply_to_pause(session, method, params, count).await
    }

    pub async fn call(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let deadline = Instant::now() + self.budget;
        let id = timeout_at(deadline, self.send(session, method, params)).await??;
        loop {
            let reply = timeout_at(deadline, self.receive())
                .await
                .with_context(|| format!("{method} timed out"))??;
            if let Some((reply_id, value)) = reply
                && reply_id == id
            {
                ensure!(value["error"].is_null(), "{method}: {}", value["error"]);
                return Ok(value["result"].clone());
            }
        }
    }

    pub async fn eval(&mut self, session: &str, expression: &str) -> Result<Value> {
        let value = self
            .call(
                Some(session),
                "Runtime.evaluate",
                json!({
                    "expression": expression, "awaitPromise": true, "returnByValue": true,
                }),
            )
            .await?;
        ensure!(
            value["exceptionDetails"].is_null(),
            "JavaScript evaluation failed: {}",
            value["exceptionDetails"]
        );
        Ok(value["result"]["value"].clone())
    }

    pub async fn open(
        &mut self,
        context: &str,
        width: u32,
        height: u32,
        theme: &str,
        observe_fetch: bool,
    ) -> Result<(String, String)> {
        let guarded = self
            .explore
            .as_ref()
            .is_some_and(|guard| guard.context == context);
        if guarded {
            self.explore
                .as_mut()
                .expect("active explore guard")
                .creating_target = true;
        }
        let created = async {
            let result = self
                .call(
                    None,
                    "Target.createTarget",
                    json!({"url":"about:blank", "browserContextId":context}),
                )
                .await?;
            let target = required_str(&result, "targetId")?.to_owned();
            let session = if guarded {
                let deadline = Instant::now() + self.budget;
                loop {
                    let guard = self.explore.as_mut().expect("active explore guard");
                    if let Some(session) = guard.parked.remove(&target) {
                        break session;
                    }
                    timeout_at(deadline, self.receive())
                        .await
                        .context("waiting for paused explore target")??;
                }
            } else {
                let reply = self
                    .call(
                        None,
                        "Target.attachToTarget",
                        json!({
                            "targetId":target, "flatten":true,
                        }),
                    )
                    .await?;
                required_str(&reply, "sessionId")?.to_owned()
            };
            Ok::<_, anyhow::Error>((session, target))
        }
        .await;
        if guarded {
            let guard = self.explore.as_mut().expect("active explore guard");
            guard.creating_target = false;
            for child in std::mem::take(&mut guard.parked).keys() {
                self.send(None, "Target.closeTarget", json!({"targetId":child}))
                    .await?;
            }
        }
        let (session, target) = created?;
        self.sessions.insert(session.clone(), Session::default());
        for domain in ["Page", "Runtime", "Network", "Log", "DOM", "Inspector"] {
            self.call(Some(&session), &format!("{domain}.enable"), json!({}))
                .await?;
        }
        self.call(
            Some(&session),
            "Network.setCacheDisabled",
            json!({"cacheDisabled":true}),
        )
        .await?;
        let tree = self
            .call(Some(&session), "Page.getFrameTree", json!({}))
            .await?;
        self.sessions
            .get_mut(&session)
            .expect("known session")
            .main_frame_id = required_str(&tree["frameTree"]["frame"], "id")?.to_owned();
        self.call(
            Some(&session),
            "Page.setLifecycleEventsEnabled",
            json!({"enabled": true}),
        )
        .await?;
        self.resize(&session, width, height).await?;
        self.call(
            Some(&session),
            "Emulation.setEmulatedMedia",
            json!({
                "features": [{"name": "prefers-color-scheme", "value": theme}],
            }),
        )
        .await?;
        let fetch_observer = if observe_fetch {
            self.call(
                Some(&session),
                "Runtime.addBinding",
                json!({"name": FETCH_MODE_BINDING}),
            )
            .await?;
            FETCH_MODE_OBSERVER
        } else {
            ""
        };
        let theme = json!(theme);
        let source = format!(
            r#"{LAYOUT}
{CHAOS}
{fetch_observer}
{BODY_READ_OBSERVER}
window.__pokeChaos.initGuards();
(() => {{
    const apply = () => {{ document.documentElement.dataset.theme = {theme}; }};
    if (document.documentElement) apply();
    else {{
        const observer = new MutationObserver(() => {{
            if (document.documentElement) {{ apply(); observer.disconnect(); }}
        }});
        observer.observe(document, {{ childList: true }});
    }}
}})();"#
        );
        self.call(
            Some(&session),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({"source": source}),
        )
        .await?;
        if guarded {
            let origin = self
                .explore
                .as_ref()
                .expect("active explore guard")
                .origin
                .clone();
            self.read_only(&session, origin).await?;
            self.call(Some(&session), "Runtime.runIfWaitingForDebugger", json!({}))
                .await?;
        }
        Ok((session, target))
    }

    pub async fn resize(&mut self, session: &str, width: u32, height: u32) -> Result<()> {
        self.call(
            Some(session),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width, "height": height, "deviceScaleFactor": 1, "mobile": false,
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn navigate(
        &mut self,
        session: &str,
        url: &str,
        ready: &str,
    ) -> Result<Option<HttpFailure>> {
        let state = self.sessions.get_mut(session).context("unknown session")?;
        state.loaded = None;
        state.http_errors.clear();
        self.begin_visit(session);
        let result = self
            .call(Some(session), "Page.navigate", json!({"url": url}))
            .await?;
        if let Some(loader) = result["loaderId"].as_str() {
            if result["errorText"].is_null() {
                let deadline = Instant::now() + self.budget;
                while {
                    let state = &self.sessions[session];
                    let expected = if state.main_loader_id.is_empty() {
                        loader
                    } else {
                        &state.main_loader_id
                    };
                    state.loaded.as_deref() != Some(expected)
                } {
                    timeout_at(deadline, self.receive())
                        .await
                        .context("waiting for main-frame DOMContentLoaded")??;
                }
            }
            if let Some(failure) = self
                .sessions
                .get_mut(session)
                .expect("known session")
                .http_errors
                .remove(loader)
            {
                return Ok(Some(failure));
            }
        }
        ensure!(
            result["errorText"].is_null(),
            "navigation to {}: {}",
            sanitized_path(url),
            result["errorText"]
        );
        self.wait_for_selector(session, ready)
            .await
            .context("waiting for route readiness timed out")?;
        self.settle(session).await?;
        Ok(None)
    }

    pub async fn wait_network_quiet(&mut self, session: &str) -> Result<()> {
        let start = Instant::now();
        let deadline = start + self.budget;
        loop {
            let now = Instant::now();
            let expired = self.sessions[session]
                .requests
                .values()
                .any(|request| request.grace_deadline.is_some_and(|expires| expires <= now));
            if expired && now < deadline {
                // Headers alone only settle an unread no-store body.
                let pending = timeout_at(
                    deadline,
                    self.eval(session, "window.__pokePendingBodyReads"),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|value| value.as_u64());
                let state = self.sessions.get_mut(session).context("unknown session")?;
                state.requests.retain(|_, request| {
                    if request.grace_deadline.is_some_and(|expires| expires <= now) {
                        if pending == Some(0) {
                            return false;
                        }
                        request.grace_deadline = Some(Instant::now() + Duration::from_millis(250));
                    }
                    true
                });
            }
            let now = Instant::now();
            let state = self.sessions.get_mut(session).context("unknown session")?;
            let mut active = state
                .requests
                .values()
                .filter(|request| request.kind != "EventSource")
                .peekable();
            let idle = active.peek().is_none();
            let next_quiet = state.last_network.unwrap_or(start).max(start) + self.quiet;
            if idle && now >= next_quiet {
                return Ok(());
            }
            if now >= deadline {
                let mut details: Vec<_> = active
                    .map(|request| {
                        format!(
                            "{} {} resourceType={} status={} mimeType={}",
                            request.method,
                            request.path,
                            request.kind,
                            request
                                .status
                                .map_or_else(|| "pending".into(), |status| status.to_string()),
                            if request.mime.is_empty() {
                                "unknown"
                            } else {
                                &request.mime
                            },
                        )
                    })
                    .collect();
                details.sort();
                bail!(
                    "network quiet timed out ({} requests in flight): {}",
                    details.len(),
                    details.join("; ")
                );
            }
            let next_check = if idle {
                next_quiet
            } else {
                active
                    .filter_map(|request| request.grace_deadline)
                    .min()
                    .unwrap_or(deadline)
            };
            if let Ok(result) = timeout_at(next_check.min(deadline), self.receive()).await {
                result?;
            }
        }
    }

    pub async fn pump_for(&mut self, duration: Duration) -> Result<()> {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            match timeout_at(deadline, self.receive()).await {
                Ok(result) => {
                    result?;
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    pub async fn frames(&mut self, session: &str) -> Result<()> {
        self.eval(session, "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))").await?;
        Ok(())
    }

    pub async fn settle(&mut self, session: &str) -> Result<()> {
        self.wait_network_quiet(session).await?;
        self.frames(session).await
    }

    pub async fn wait_for_selector(&mut self, session: &str, selector: &str) -> Result<()> {
        let expression = format!(
            r#"new Promise(resolve => {{
            const selector = {};
            const deadline = performance.now() + {};
            function check() {{
                const el = document.querySelector(selector);
                if (el && el.checkVisibility({{opacityProperty:true,visibilityProperty:true}})
                    && el.getBoundingClientRect().width > 0) resolve(true);
                else if (performance.now() >= deadline) resolve(false);
                else requestAnimationFrame(check);
            }}
            check();
        }})"#,
            json!(selector),
            self.budget.as_millis().saturating_sub(50)
        );
        ensure!(
            self.eval(session, &expression)
                .await
                .with_context(|| format!("wait for {selector}"))?
                == true,
            "visible selector not found: {selector}"
        );
        Ok(())
    }

    pub async fn point(&mut self, session: &str, selector: &str) -> Result<(f64, f64)> {
        self.wait_for_selector(session, selector).await?;
        let expression = format!(
            r#"new Promise(resolve => {{
            const selector = {};
            const deadline = performance.now() + {};
            let previous;
            function check() {{
                const el = document.querySelector(selector);
                if (el) {{
                    if (el.scrollIntoViewIfNeeded) el.scrollIntoViewIfNeeded();
                    else el.scrollIntoView({{block:"nearest",inline:"nearest"}});
                    const r = el.getBoundingClientRect();
                    const rect = [r.x,r.y,r.width,r.height];
                    const x = (Math.max(0,r.left) + Math.min(innerWidth,r.right)) / 2;
                    const y = (Math.max(0,r.top) + Math.min(innerHeight,r.bottom)) / 2;
                    const hit = document.elementFromPoint(x,y);
                    if (previous && rect.every((v,i) => Math.abs(v-previous[i]) < 0.25)
                        && el.checkVisibility({{opacityProperty:true,visibilityProperty:true}})
                        && !el.matches(":disabled") && !el.closest('[aria-disabled="true"]')
                        && hit && el.contains(hit)) return resolve([x,y]);
                    previous = rect;
                }}
                if (performance.now() >= deadline) return resolve(null);
                requestAnimationFrame(check);
            }}
            requestAnimationFrame(check);
        }})"#,
            json!(selector),
            self.budget.as_millis().saturating_sub(50)
        );
        let p = self
            .eval(session, &expression)
            .await
            .with_context(|| format!("actionability for {selector}"))?;
        match (p[0].as_f64(), p[1].as_f64()) {
            (Some(x), Some(y)) => Ok((x, y)),
            _ => bail!("selector is not actionable: {selector}"),
        }
    }

    pub async fn click(&mut self, session: &str, selector: &str) -> Result<()> {
        let point = self.point(session, selector).await?;
        self.click_at(session, point).await
    }

    pub async fn click_at(&mut self, session: &str, (x, y): (f64, f64)) -> Result<()> {
        self.dispatch_click(session, (x, y), false).await
    }

    pub async fn fault_click(&mut self, session: &str, point: (f64, f64)) -> Result<bool> {
        if self.sessions[session]
            .fault
            .as_ref()
            .context("no configured fault")?
            .armed
        {
            return Ok(false);
        }
        self.dispatch_click(session, point, true).await?;
        Ok(true)
    }

    async fn dispatch_click(
        &mut self,
        session: &str,
        (x, y): (f64, f64),
        fault_click: bool,
    ) -> Result<()> {
        for (kind, button, buttons, count) in [
            ("mouseMoved", "none", 0, 0),
            ("mousePressed", "left", 1, 1),
            ("mouseReleased", "left", 0, 1),
        ] {
            if fault_click && kind == "mouseReleased" {
                let fault = self
                    .sessions
                    .get_mut(session)
                    .and_then(|s| s.fault.as_mut())
                    .context("no configured fault")?;
                fault.armed = true;
            }
            self.call(Some(session), "Input.dispatchMouseEvent", json!({
                "type": kind, "x": x, "y": y, "button": button, "buttons": buttons, "clickCount": count,
            })).await?;
        }
        Ok(())
    }

    pub async fn tap_at(&mut self, session: &str, (x, y): (f64, f64)) -> Result<()> {
        for (kind, points) in [
            ("touchStart", json!([{"x":x, "y":y}])),
            ("touchEnd", json!([])),
        ] {
            self.call(
                Some(session),
                "Input.dispatchTouchEvent",
                json!({"type":kind, "touchPoints":points}),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn key(&mut self, session: &str, key: &str) -> Result<()> {
        let (vk, text) = match key {
            "Escape" => (27, ""),
            "Tab" => (9, ""),
            "Enter" => (13, "\r"),
            _ => bail!("unsupported key: {key}"),
        };
        for kind in ["keyDown", "keyUp"] {
            self.call(
                Some(session),
                "Input.dispatchKeyEvent",
                json!({
                    "type": kind, "key": key, "code": key, "windowsVirtualKeyCode": vk,
                    "text": if kind == "keyDown" { text } else { "" },
                }),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn fault(
        &mut self,
        session: &str,
        pattern: &str,
        action: FaultAction,
        method: FaultMethod,
    ) -> Result<()> {
        let pattern = FaultPattern::new(pattern)?;
        let cdp_patterns = pattern.cdp_patterns();
        let state = self.sessions.get_mut(session).context("unknown session")?;
        ensure!(
            state.fault.is_none(),
            "previous Fetch fault is still active"
        );
        state.fault = Some(Fault {
            pattern,
            opaque: false,
            opaque_requests: HashSet::new(),
            claimed_requests: HashSet::new(),
            other_method: None,
            action,
            method,
            armed: false,
            claimed: 0,
            deliveries: HashMap::new(),
            delayed_request: None,
        });
        self.call(
            Some(session),
            "Fetch.enable",
            json!({
                "patterns":cdp_patterns,
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn end_fault(&mut self, session: &str, expected: usize) -> Result<FaultResult> {
        let deadline = Instant::now() + self.budget;
        loop {
            let fault = self.sessions[session]
                .fault
                .as_ref()
                .context("no configured fault")?;
            if fault.confirmed() >= expected || fault.opaque || Instant::now() >= deadline {
                break;
            }
            if let Ok(result) = timeout_at(deadline, self.receive()).await {
                result?;
            }
        }
        // Disabling Fetch releases any response whose delay had not yet elapsed.
        self.delayed.take_if(|delayed| delayed.session == session);
        self.call(Some(session), "Fetch.disable", json!({})).await?;
        let fault = self
            .sessions
            .get_mut(session)
            .context("unknown session")?
            .fault
            .take()
            .context("no configured fault")?;
        Ok(FaultResult {
            confirmed: fault.confirmed(),
            opaque: fault.opaque,
            other_method: if fault.claimed == 0 {
                fault.other_method
            } else {
                None
            },
        })
    }

    pub fn begin_visit(&mut self, session: &str) {
        let state = self.sessions.get_mut(session).expect("known session");
        state.requests.clear();
        state.last_network = None;
        state.request_count = 0;
        state.api_calls.clear();
        state.sse_streams.clear();
        state.broken_assets.clear();
        state.bundle = BundleTransfer::default();
        state.console.clear();
        state.exceptions.clear();
    }

    pub async fn guard_explore(&mut self, context: &str, origin: Origin) -> Result<()> {
        self.explore = Some(ExploreGuard {
            context: context.to_owned(),
            origin,
            creating_target: false,
            parked: HashMap::new(),
        });
        self.call(
            None,
            "Target.setAutoAttach",
            json!({
                "autoAttach":true, "waitForDebuggerOnStart":true, "flatten":true,
                "filter":[{"type":"page"}, {"exclude":true}],
            }),
        )
        .await?;
        Ok(())
    }

    async fn read_only(&mut self, session: &str, origin: Origin) -> Result<()> {
        self.sessions
            .get_mut(session)
            .context("unknown session")?
            .read_only_origin = Some(origin);
        self.call(
            Some(session),
            "Network.setBypassServiceWorker",
            json!({"bypass":true}),
        )
        .await?;
        self.call(
            Some(session),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({"source": READ_ONLY_SCRIPT}),
        )
        .await?;
        self.call(
            Some(session),
            "Fetch.enable",
            json!({"patterns":[{"urlPattern":"*"}]}),
        )
        .await?;
        Ok(())
    }

    pub fn network_snapshot(&self, session: &str, page: &mut Value) {
        let state = &self.sessions[session];
        page["request_count"] = json!(state.request_count);
        page["metrics"] = state.bundle.metrics();
        let serialize = |calls: &BTreeMap<String, CallStats>| {
            Value::Array(calls.iter().map(|(endpoint, stats)| {
            json!({"endpoint":endpoint, "count":stats.count, "statuses":stats.statuses})
        }).collect())
        };
        page["api_calls"] = serialize(&state.api_calls);
        page["sse_streams"] = serialize(&state.sse_streams);
    }

    pub fn loaded_script_paths(&self, session: &str) -> &BTreeSet<String> {
        &self.sessions[session].bundle.loaded_script_paths
    }

    pub fn poke_blocked_urls(&self, session: &str) -> &BTreeSet<String> {
        &self.sessions[session].poke_blocked_urls
    }

    pub fn broken_assets(&self, session: &str) -> impl Iterator<Item = &(String, String, String)> {
        self.sessions[session].broken_assets.iter()
    }

    pub fn errors(&mut self, session: &str) -> (Vec<String>, Vec<String>) {
        let state = self.sessions.get_mut(session).expect("known session");
        (
            std::mem::take(&mut state.console),
            std::mem::take(&mut state.exceptions),
        )
    }

    pub fn forget(&mut self, session: &str) {
        self.sessions.remove(session);
    }
}

pub fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .with_context(|| format!("CDP response missing {key}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_component_names_and_removes_content_hashes() {
        for name in ["chunk-deadbeef.js", "chunk-12345678abcdef.mjs"] {
            let extension = name.rsplit_once('.').unwrap().1;
            assert_eq!(normalized_chunk(name), format!("chunk.{extension}"));
        }
        for name in [
            "chunk-UserList.js",
            "chunk-UserCard.js",
            "chunk-userCard.js",
            "chunk-Customer.js",
            "bundle-MyOrders.js",
            "widget-IPConfig.js",
            "tab-Profile2.js",
        ] {
            assert_eq!(
                normalized_chunk(&format!("/assets/{name}")),
                format!("assets/{name}")
            );
        }
        for (path, expected) in [
            ("index-CzjbuqEx.js", "index.js"),
            ("index-Bf3k9Qp2.js", "index.js"),
            ("assets/studio-BkVjLSkr.js", "assets/studio.js"),
            ("my-feature-1234abcd.js", "my-feature.js"),
            ("heavy-9f8e7d6c.js", "heavy.js"),
            ("index-C7q9JLHI.js", "index.js"),
            ("studio-DSIrti4m.js", "studio.js"),
        ] {
            assert_eq!(normalized_chunk(path), expected);
        }
    }

    #[test]
    fn normalizes_bundle_filenames_and_aggregates_transfer() {
        for (path, expected) in [
            ("/index-CzjbuqEx.js", "index.js"),
            ("/assets/studio-BkVjLSkr.js", "assets/studio.js"),
            ("/app-a1b2c3d4.js", "app.js"),
            ("/other/heavy-q-Gk7_hj.mjs", "other/heavy.mjs"),
            (
                "/assets/customer-settings.js",
                "assets/customer-settings.js",
            ),
        ] {
            assert_eq!(normalized_chunk(path), expected);
        }
        let mut transfer = BundleTransfer::default();
        for (kind, path, bytes) in [
            ("Script", "/index-CzjbuqEx.js", 2048.0),
            ("Script", "/index-a1b2c3d4.js", 1040.0),
            ("Script", "/heavy-9f8e7d6c.js", 8192.0),
            ("Stylesheet", "/theme.css", 4096.0),
            ("Image", "/icon.svg", 65536.0),
        ] {
            transfer.record(
                &InFlight {
                    path: path.into(),
                    status: Some(200),
                    kind: kind.into(),
                    ..InFlight::default()
                },
                bytes,
            );
        }
        let metrics = transfer.metrics();
        assert_eq!(metrics["js_transfer_kb"], 11.0);
        assert_eq!(metrics["css_transfer_kb"], 4.0);
        assert_eq!(metrics["max_chunk_kb"], 8.0);
        assert_eq!(metrics["loaded_js_chunks"], json!(["heavy.js", "index.js"]));
        assert_eq!(
            metrics["js_chunk_transfer_bytes"][1],
            json!({"chunk":"index.js","bytes":3088.0})
        );
        transfer.record(
            &InFlight {
                path: "/missing-CzjbuqEx.js".into(),
                kind: "Script".into(),
                status: Some(404),
                ..InFlight::default()
            },
            9.0 * 1024.0,
        );
        let metrics = transfer.metrics();
        assert_eq!(metrics["js_transfer_kb"], 20.0);
        assert_eq!(metrics["max_chunk_kb"], 8.0);
        assert_eq!(metrics["loaded_js_chunks"], json!(["heavy.js", "index.js"]));
    }

    #[test]
    fn fault_patterns_respect_path_segments_origin_and_explicit_wildcards() {
        let path = FaultPattern::new("/booking").unwrap();
        assert!(path.matches("https://test:8000/booking?quota=yes"));
        assert!(path.matches("https://test:8000/booking/current"));
        assert!(!path.matches("https://test:8000/booking-preview"));
        assert!(!path.matches("https://test:8000/prefix/booking"));
        assert!(!path.matches("https://test:8000/?next=/booking"));
        let exact_origin = FaultPattern::new("https://test:8000/booking").unwrap();
        assert!(exact_origin.matches("https://test:8000/booking?quota=yes"));
        assert!(!exact_origin.matches("https://test:8001/booking"));
        assert!(!exact_origin.matches("https://test:8000/booking-preview"));
        let glob = FaultPattern::new("/booking*/status").unwrap();
        assert!(glob.matches("https://test:8000/booking-preview/status?id=5"));
        assert!(!glob.matches("https://test:8000/booking-preview/status-extra"));
        let query = FaultPattern::new("/booking?scope=one").unwrap();
        assert!(query.matches("https://test:8000/booking?scope=one"));
        assert!(!query.matches("https://test:8000/booking?scope=one-other"));
    }

    #[test]
    fn finite_body_requires_content_length_and_excludes_chunking_and_events() {
        assert_eq!(
            content_length(&json!({"headers":{"content-length":"2"}})),
            Some(2)
        );
        assert!(content_length(&json!({"headers":{}})).is_none());
        assert!(
            content_length(
                &json!({"headers":{"content-length":"2", "Transfer-Encoding":"gzip, CHUNKED"}})
            )
            .is_none()
        );
        assert!(
            content_length(
                &json!({"headers":{"content-length":"2"}, "mimeType":"text/event-stream"})
            )
            .is_none()
        );
    }

    #[test]
    fn normalizes_endpoint_segments_and_strips_query_and_fragment() {
        let path = sanitized_path(
            "https://example.test/a/007/c27e4fea-5b13-46a1-8134-01c9c16dccde/a17?q=private#token",
        );
        assert_eq!(normalize_path(&path), "/a/:id/:id/a17");
        assert_eq!(normalize_path("/a//5/"), "/a//:id/");
    }

    #[test]
    fn distinguishes_reply_event_and_control() {
        let msg = Message::text(r#"{"id":42,"sessionId":"a","result":{}}"#);
        assert!(matches!(frame(msg).unwrap(), Frame::Reply(42, _)));
        let msg = Message::text(
            r#"{"method":"Network.loadingFinished","sessionId":"b","params":{"requestId":"x"}}"#,
        );
        assert!(matches!(frame(msg).unwrap(), Frame::Event(event) if event["sessionId"] == "b"));
        assert!(matches!(
            frame(Message::Ping(Default::default())).unwrap(),
            Frame::Ignore
        ));
        assert!(frame(Message::text("{}")).is_err());
    }
}
