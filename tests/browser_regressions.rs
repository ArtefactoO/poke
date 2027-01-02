use serde_json::Value;
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Command, Output},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

struct Server {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Server {
    fn start(handler: impl Fn(&str) -> String + Send + 'static) -> Self {
        Self::serve(move |route, stream| {
            let _ = stream.write_all(handler(route).as_bytes());
        })
    }

    fn serve(handler: impl Fn(&str, &mut TcpStream) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let log = requests.clone();
        let stopping = stop.clone();
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::Relaxed) {
                    break;
                }
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                if reader.read_line(&mut request).unwrap_or_default() == 0 {
                    continue;
                }
                for line in reader.lines().map_while(Result::ok) {
                    if line.is_empty() {
                        break;
                    }
                }
                let route = request
                    .rsplit_once(' ')
                    .map(|(route, _)| route)
                    .unwrap_or_default();
                log.lock().unwrap().push(route.to_owned());
                handler(route, &mut stream);
            }
        });
        Self {
            address,
            requests,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

fn page(body: &str) -> String {
    let html = format!(
        r#"<!doctype html><html lang="en"><title>Poke regression</title>
        <style>@layer base, utilities; @layer base {{
            body{{margin:0}} main{{min-height:100vh;background:white;color:black}}
        }}</style><main><h1>Test page</h1>{body}</main></html>"#
    );
    response(
        "200 OK",
        "Content-Type: text/html; charset=utf-8\r\n",
        &html,
    )
}

fn run(chrome: &std::ffi::OsStr, server: &Server, routes: &str) -> (Output, Value) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("test.poke.toml");
    let out = dir.path().join("report");
    fs::write(
        &config,
        format!(
            r#"name = "poke-regression"
        base_url = "http://{}"
        viewports = ["1440x900"]
        themes = ["dark"]
        [timeouts]
        network_quiet_ms = 80
        step_timeout_ms = 2200
        toast_window_ms = 350
        {routes}
    "#,
            server.address
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(["run", "--no-axe", "--chrome"])
        .arg(chrome)
        .arg("--config")
        .arg(config)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
    (output, report)
}

fn rules(report: &Value, route: &str) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["route_id"] == route)
        .map(|finding| finding["rule"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn layout_uses_chromium_from_environment() {
    let chrome =
        fs::canonicalize(env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME")).unwrap();
    let server = Server::start(|_| page(""));
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("test.poke.toml");
    let out = dir.path().join("report");
    fs::write(
        &config,
        format!(
            r#"name = "env-chromium"
base_url = "http://{}"
viewports = ["1440x900"]
themes = ["dark"]
[[routes]]
id = "home"
path = "/"
ready_selector = "main"
"#,
            server.address
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(["layout", "--no-axe", "--config"])
        .arg(config)
        .arg("--out")
        .arg(&out)
        .env("POKE_CHROME", &chrome)
        .env_remove("CHROME_BIN")
        .env("CHROME", dir.path().join("missing chrome"))
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value =
        serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
    assert_eq!(report["browser_binary"], serde_json::json!(chrome));
    assert_eq!(report["summary"]["pages_checked"], 1);
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn validates_fault_delivery_and_mutation_feedback() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let origin = Arc::new(OnceLock::new());
    let allowed_origin = origin.clone();
    let cross_origin = Server::start(move |request| match request {
        "OPTIONS /depot" => response(
            "204 No Content",
            &format!(
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Headers: X-Depot\r\nAccess-Control-Allow-Methods: GET\r\n",
                allowed_origin.get().unwrap()
            ),
            "",
        ),
        _ => response("200 OK", "", "{}"),
    });
    let remote_address = cross_origin.address;
    let main = Server::start(move |request| match request {
        "POST /no-store"
        | "POST /booking"
        | "POST /booking-preview"
        | "PUT /booking"
        | "PATCH /booking"
        | "POST /failure"
        | "POST /unknown"
        | "PUT /other" => response(
            "200 OK",
            "Content-Type: application/json\r\nCache-Control: no-store\r\n",
            "{}",
        ),
        "GET /booking?quota" => response("200 OK", "Content-Type: application/json\r\n", "{}"),
        "GET /normal" => page(
            r#"<button id="submit">Submit</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{const r=await fetch('/no-store',{method:'POST'});
            document.querySelector('[role=status]').textContent = 'Sending';
            setTimeout(()=>document.querySelector('[role=status]').textContent = 'Done '+r.status,30);};
            </script>"#,
        ),
        "GET /booking-page" => page(
            r#"<button id="submit">Book</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{const quota=await fetch('/booking?quota');await quota.text();
            const preview=await fetch('/booking-preview',{method:'POST'});
            const put=await fetch('/booking',{method:'PUT'});
            const post=await fetch('/booking',{method:'POST'});
            await fetch('/observed/'+[quota.status,preview.status,put.status,post.status].join('/'));
            document.querySelector('[role=status]').textContent='Pickup booked';};</script>"#,
        ),
        "GET /patch-page" => page(
            r#"<button id="submit">Edit</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{const post=await fetch('/booking',{method:'POST'});
            const patch=await fetch('/booking',{method:'PATCH'});
            await fetch('/patch-observed/'+post.status+'/'+patch.status);
            document.querySelector('[role=status]').textContent=patch.ok?'Pickup updated':'Pickup wasn’t updated';};</script>"#,
        ),
        "GET /other-page" => page(
            r#"<button id="submit">Edit</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{await fetch('/other',{method:'PUT'});
            document.querySelector('[role=status]').textContent='Pickup updated';};</script>"#,
        ),
        "GET /failure-page" => page(
            r#"<button id="submit">Book</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{const r=await fetch('/failure',{method:'POST'});
            document.querySelector('[role=status]').textContent=r.ok?'Pickup booked':"Pickup wasn't booked";};</script>"#,
        ),
        "GET /unknown-page" => page(
            r#"<button id="submit">Book</button><p role="status">Idle</p><script>
            submit.onclick=async()=>{await fetch('/unknown',{method:'POST'});
            document.querySelector('[role=status]').textContent='Check your dashboard';};</script>"#,
        ),
        "GET /cors" => page(&format!(
            r#"<button id="filter">Filter</button>
            <output id="counter">8</output><table><tbody><tr><td>Entry</td></tr></tbody></table>
            <script>filter.onclick=async()=>{{const r=await fetch('http://{remote_address}/depot',{{credentials:'include',headers:{{'X-Depot':'1'}}}});
            if(r.status===503) document.querySelector('tbody').replaceChildren();}};</script>"#
        )),
        "GET /same-origin" => page(
            r#"<button id="filter">Filter</button>
            <table><tbody><tr><td>Entry</td></tr></tbody></table>
            <script>filter.onclick=async()=>{const r=await fetch('/same-origin-events',{mode:'no-cors'});
            await fetch('/same-origin-observed/'+r.status+'/'+r.type);};</script>"#,
        ),
        "GET /opaque-page" => page(&format!(
            r#"<button id="filter">Filter</button>
            <table><tbody><tr><td>Entry</td></tr></tbody></table>
            <script>filter.onclick=async()=>{{const r=await fetch('http://{remote_address}/opaque',{{mode:'no-cors'}});
            await fetch('/opaque-observed/'+r.status);}};</script>"#
        )),
        "GET /duplicates" => page(
            r#"<button id="submit">Save</button><script>
            submit.onclick=()=>{{let div=document.createElement('div');
            div.innerHTML='<div data-slot="toast" role="status">Saved</div><div data-slot="toast" role="status">Saved</div>';
            document.querySelector('main').append(div);}};</script>"#,
        ),
        "GET /missing" => {
            page(r#"<button id="filter">Filter</button><button id="submit">Submit</button>"#)
        }
        _ => response("204 No Content", "", ""),
    });
    origin.set(format!("http://{}", main.address)).unwrap();
    let (_, report) = run(
        &chrome,
        &main,
        r##"
        [[routes]]
        id = "normal"
        path = "/normal"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        [[routes]]
        id = "booking"
        path = "/booking-page"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        mutate_api_pattern = "/booking"
        [[routes]]
        id = "patch"
        path = "/patch-page"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        mutate_api_pattern = "/booking"
        mutate_method = "PATCH"
        [[routes]]
        id = "other"
        path = "/other-page"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        mutate_api_pattern = "/other"
        [[routes]]
        id = "failure"
        path = "/failure-page"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        mutate_api_pattern = "/failure"
        [[routes]]
        id = "unknown"
        path = "/unknown-page"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        mutate_api_pattern = "/unknown"
        [[routes]]
        id = "cors"
        path = "/cors"
        ready_selector = "main"
        [routes.chaos]
        filter_trigger = "#filter"
        filter_api_pattern = "/depot"
        [[routes]]
        id = "same-origin"
        path = "/same-origin"
        ready_selector = "main"
        [routes.chaos]
        filter_trigger = "#filter"
        filter_api_pattern = "/same-origin-events"
        [[routes]]
        id = "opaque"
        path = "/opaque-page"
        ready_selector = "main"
        [routes.chaos]
        filter_trigger = "#filter"
        filter_api_pattern = "/opaque"
        [[routes]]
        id = "duplicates"
        path = "/duplicates"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
        [[routes]]
        id = "missing"
        path = "/missing"
        ready_selector = "main"
        [routes.chaos]
        auth_trigger = "#filter"
        auth_api_pattern = "/not-requested"
        filter_trigger = "#filter"
        filter_reset_trigger = "#filter"
        filter_api_pattern = "/not-requested"
        mutate_trigger = "#submit"
        mutate_api_pattern = "/not-requested"
    "##,
    );
    assert!(rules(&report, "normal").is_empty(), "{report}");
    assert_eq!(
        rules(&report, "booking"),
        ["chaos_mutate_500_false_success"]
    );
    assert!(rules(&report, "patch").is_empty(), "{report}");
    assert_eq!(rules(&report, "other"), ["chaos_unverified"], "{report}");
    assert!(rules(&report, "failure").is_empty(), "{report}");
    assert_eq!(
        rules(&report, "duplicates"),
        ["chaos_duplicate_toast"],
        "{report}"
    );
    assert_eq!(
        rules(&report, "same-origin"),
        ["chaos_503_stale_rows"],
        "{report}"
    );
    assert_eq!(rules(&report, "opaque"), ["chaos_unverified"], "{report}");
    let opaque = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["route_id"] == "opaque")
        .unwrap();
    assert!(
        opaque["actual"]
            .as_str()
            .unwrap()
            .contains("opaque no-cors response"),
        "{opaque}"
    );
    assert_eq!(rules(&report, "unknown"), ["chaos_mutate_500_ambiguous"]);
    assert_eq!(
        rules(&report, "cors"),
        ["stale_counter_on_error"],
        "{report}"
    );
    assert_eq!(rules(&report, "missing"), ["chaos_unverified"; 4]);
    let requests = main.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .any(|r| r == "GET /same-origin-observed/503/basic")
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.as_str() == "GET /booking?quota")
            .count(),
        2
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.as_str() == "POST /booking")
            .count(),
        3
    );
    assert!(
        requests
            .iter()
            .any(|r| r == "GET /observed/200/200/200/500")
    );
    assert!(requests.iter().any(|r| r == "GET /patch-observed/200/500"));
    assert!(requests.iter().any(|r| r == "GET /opaque-observed/0"));
    let cors_requests = cross_origin.requests.lock().unwrap();
    assert!(cors_requests.iter().any(|r| r == "OPTIONS /depot"));
    assert!(!cors_requests.iter().any(|r| r == "GET /depot"));
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn default_profile_and_visible_readonly_are_clean_and_overlay_is_unique() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /readonly" => page(
            r#"<label>Readonly <input readonly value="Visible" style="pointer-events:none"></label>"#,
        ),
        "GET /overlay" => page(
            r#"<button style="position:fixed;left:0;top:80px;width:180px;height:40px">Covered</button>
            <div role="status" style="position:fixed;z-index:30;left:0;top:80px;width:180px;height:40px;background:white">Overlay</div>
            <button id="submit" style="position:fixed;left:300px;top:80px">Submit</button>"#,
        ),
        _ => response("204 No Content", "", ""),
    });
    let (_, report) = run(
        &chrome,
        &server,
        r##"
        [[routes]]
        id = "readonly"
        path = "/readonly"
        ready_selector = "main"
        [[routes]]
        id = "overlay"
        path = "/overlay"
        ready_selector = "main"
        [routes.chaos]
        mutate_trigger = "#submit"
    "##,
    );
    assert!(rules(&report, "readonly").is_empty(), "{report}");
    assert_eq!(rules(&report, "overlay"), ["overlay_occlusion"], "{report}");
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn request_with_no_response_headers_times_out() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page("<script>fetch('/pending?token=diagnostic-secret')</script>"),
        "GET /pending?token=diagnostic-secret" => {
            thread::sleep(Duration::from_millis(1700));
            response("200 OK", "", "{}")
        }
        "GET /good" => page("<p>Good route</p>"),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("test.poke.toml");
    fs::write(
        &config,
        format!(
            r#"name = "pending"
        base_url = "http://{}"
        viewports = ["360x800"]
        themes = ["dark"]
        [timeouts]
        network_quiet_ms = 80
        step_timeout_ms = 1200
        [[routes]]
        id = "pending"
        path = "/"
        ready_selector = "main"
        [[routes]]
        id = "good"
        path = "/good"
        ready_selector = "main"

    "#,
            server.address
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(["layout", "--chrome"])
        .arg(chrome)
        .arg("--config")
        .arg(config)
        .arg("--out")
        .arg(dir.path().join("out"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("GET /pending resourceType=Fetch status=pending mimeType=unknown"),
        "{stderr}"
    );
    assert!(!stderr.contains("diagnostic-secret"), "{stderr}");
    let out = dir.path().join("out");
    let report = read_json(out.join("report.json"));
    assert_eq!(rules(&report, "pending"), ["route_timeout"]);
    assert_eq!(report["pages"][0]["route_id"], "good", "{report}");
    assert!(out.join("sheet.html").is_file());
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn waits_for_streamed_get_and_chunked_post_before_layout() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::serve(|request, stream| {
        let initial = match request {
            "GET /slow" => page(
                r#"<script>fetch('/stream').then(r=>r.json()).then(()=>document.querySelector('main').style.width='1999px');</script>"#,
            ),
            "GET /finite" => page(
                r#"<script>fetch('/finite-post',{method:'POST'}).then(r=>r.json()).then(()=>document.querySelector('main').style.width='1999px');</script>"#,
            ),
            "GET /chunked" => page(
                r#"<script>fetch('/chunks',{method:'POST'}).then(r=>r.json()).then(()=>document.querySelector('main').style.width='1999px');</script>"#,
            ),
            "GET /stream" => {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{");
                thread::sleep(Duration::from_millis(1700));
                "}".into()
            }
            "POST /finite-post" => {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\nCache-Control: no-store\r\n\r\n{");
                thread::sleep(Duration::from_millis(1200));
                "}".into()
            }
            "POST /chunks" => {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n");
                thread::sleep(Duration::from_millis(1700));
                "1\r\n}\r\n0\r\n\r\n".into()
            }
            _ => response("204 No Content", "", ""),
        };
        let _ = stream.write_all(initial.as_bytes());
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [[routes]]
        id = "slow"
        path = "/slow"
        ready_selector = "main"
        [[routes]]
        id = "chunked"
        path = "/chunked"
        ready_selector = "main"
        [[routes]]
        id = "finite"
        path = "/finite"
        ready_selector = "main"
    "#,
    );
    assert_eq!(rules(&report, "slow"), ["page_overflow_x"], "{report}");
    assert_eq!(rules(&report, "chunked"), ["page_overflow_x"], "{report}");
    assert_eq!(rules(&report, "finite"), ["page_overflow_x"], "{report}");
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn reads_css_layer_blocks_in_source_order() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        let platform = "@layer platform-ui { main { color: black; } }";
        let utilities = "@layer utilities { body { color: black; } }";
        let layers = match request {
            "GET /reversed" => format!("{utilities}{platform}"),
            "GET /ordered" => format!("{platform}{utilities}"),
            _ => return response("204 No Content", "", ""),
        };
        response(
            "200 OK",
            "Content-Type: text/html; charset=utf-8\r\n",
            &format!(
                "<!doctype html><title>Layers</title><style>{layers}</style><main><h1>Test</h1></main>"
            ),
        )
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [thresholds]
        required_layer_order = ["platform-ui", "utilities"]
        [[routes]]
        id = "reversed"
        path = "/reversed"
        ready_selector = "main"
        [[routes]]
        id = "ordered"
        path = "/ordered"
        ready_selector = "main"
    "#,
    );
    assert_eq!(
        rules(&report, "reversed"),
        ["css_layer_cascade"],
        "{report}"
    );
    assert!(rules(&report, "ordered").is_empty(), "{report}");
}

fn read_json(path: impl AsRef<std::path::Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn run_cli(args: &[&str], expected: i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "poke {args:?}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn captures_fetch_sse_and_broken_assets() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let open = Arc::new(Mutex::new(Vec::new()));
    let keep_open = open.clone();
    let server = Server::serve(move |request, stream| {
        let reply = match request {
            "GET /" => page(
                r#"<link rel="stylesheet" href="/missing.css">
                <script src="/missing.js"></script><img src="/invalid.png" alt="Invalid image" width="32" height="32">
                <script>fetch('/events'); fetch('/records/42?token=private'); fetch('/records/43');</script>"#,
            ),
            "GET /events" => {
                keep_open.lock().unwrap().push(stream.try_clone().unwrap());
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: keep-alive\r\n\r\ndata: ready\n\n".into()
            }
            "GET /missing.css" | "GET /missing.js" => response("404 Not Found", "", ""),
            "GET /invalid.png" => {
                response("200 OK", "Content-Type: image/png\r\n", "this is not a PNG")
            }
            _ => response("200 OK", "Content-Type: application/json\r\n", "{}"),
        };
        stream.write_all(reply.as_bytes()).unwrap();
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [[routes]]
        id = "assets"
        path = "/"
        ready_selector = "main"
    "#,
    );
    let findings = rules(&report, "assets");
    assert_eq!(
        findings
            .iter()
            .filter(|rule| *rule == "broken_asset")
            .count(),
        2,
        "{report}"
    );
    assert!(findings.contains(&"broken_image".into()), "{report}");
    let page = &report["pages"][0];
    assert_eq!(
        page["sse_streams"],
        serde_json::json!([{"endpoint":"GET /events","count":1,"statuses":[200]}])
    );
    assert_eq!(
        page["api_calls"],
        serde_json::json!([
            {"endpoint":"GET /events","count":1,"statuses":[200]},
            {"endpoint":"GET /records/:id","count":2,"statuses":[200]}
        ])
    );
    assert!(open.lock().unwrap().len() >= 2);
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn setup_clicks_by_role_and_keeps_credentials_out_of_report() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" | "GET /after" => page(
            r#"
            <dialog aria-label="Onboarding"><button aria-label=" Skip ">Continue</button></dialog>
            <script>
                const gate = document.querySelector('dialog');
                if (!localStorage.dismissed) gate.showModal();
                gate.querySelector('button').onclick = () => {
                    localStorage.dismissed = 'yes';
                    gate.close();
                };
                if (location.pathname === '/after') {
                    const value = localStorage.getItem('seed');
                    const cookie = document.cookie;
                    document.querySelector('h1').textContent = value === 'test-storage-secret' &&
                        cookie.includes('sid=test-cookie-secret') ? 'Ready' : 'Missing credentials';
                    console.error(value + ' ' + cookie);
                }
            </script>"#,
        ),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("setup.toml");
    let out = dir.path().join("run");
    fs::write(
        &config,
        format!(
            r#"
        name = "setup"
        base_url = "http://{}"
        viewports = ["360x800"]
        [setup]
        capture_first_visit = true
        local_storage = {{seed="test-storage-secret"}}
        cookies = [{{ name="sid", value="test-cookie-secret" }}]
        steps = [{{click="[data-dismiss]",optional=true}}, {{role="BUTTON",name="skip"}}]
        wait_modal_closed = true
        [[routes]]
        id = "after"
        path = "/after"
    "#,
            server.address
        ),
    )
    .unwrap();
    run_cli(
        &[
            "run",
            "--no-axe",
            "--chrome",
            &chrome,
            "--config",
            config.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        1,
    );
    let text = fs::read_to_string(out.join("report.json")).unwrap();
    assert!(!text.contains("test-storage-secret") && !text.contains("test-cookie-secret"));
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["pages"][0]["headings"][0], "Ready", "{report}");
    assert_eq!(report["summary"]["coverage"]["blocked_by_modal"], 0);
    let initial = out.join(report["first_visits"][0]["screenshot"].as_str().unwrap());
    let after = out.join(report["pages"][0]["screenshot"].as_str().unwrap());
    assert_ne!(fs::read(initial).unwrap(), fs::read(after).unwrap());
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn maps_initializes_compares_and_explores_read_only() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page(
            r#"
            <nav><a href="/detail">Details</a><a href="/alias">Alias</a><a href="/delete">Delete</a></nav>
            <div role="tablist" aria-label="Sections">
              <button id="tab" type="button" role="tab" aria-selected="false" aria-controls="panel">Diagram</button>
              <button id="destroy" type="button" role="tab" aria-selected="false" aria-controls="panel">Revoke</button>
            </div>
            <div role="tabpanel" id="panel" data-tour="first&amp;root">Overview</div>
            <script>
                tab.onclick = () => { tab.setAttribute('aria-selected','true');
                    document.querySelector('#panel').textContent = 'Diagram shown';
                    fetch('/should-not-mutate',{method:'POST'}).catch(()=>{});
                };
                destroy.onclick = () => fetch('/tab-revoked');
                fetch('/api/appointments/123');
            </script>"#,
        ),
        "GET /detail" => page(r#"<h2 data-tour="details">Details &amp; examples</h2>"#),
        "GET /alias" => response("302 Found", "Location: /detail\r\n", ""),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let p = |name| dir.path().join(name).to_str().unwrap().to_owned();
    let base = format!("http://{}", server.address);
    let initial = p("init.poke.toml");
    run_cli(
        &[
            "init", "--url", &base, "--chrome", &chrome, "--out", &initial,
        ],
        0,
    );
    let config = fs::read_to_string(&initial).unwrap();
    assert!(
        config.contains("Diagram")
            && config.contains("base, utilities")
            && config.contains("/detail"),
        "{config}"
    );
    assert!(!config.contains("path = \"/delete\""));
    let autodiscover = p("discover.poke.toml");
    fs::write(
        &autodiscover,
        format!("name = \"map & lab\"\nbase_url = \"{base}\"\nroutes = []\n"),
    )
    .unwrap();
    let map = p("map");
    let svg = p("diagram.svg");
    run_cli(
        &[
            "map",
            "--config",
            &autodiscover,
            "--out",
            &map,
            "--chrome",
            &chrome,
            "--svg",
            &svg,
        ],
        0,
    );
    let output = read_json(p("map/uimap.json"));
    assert_eq!(output["routes"].as_array().unwrap().len(), 6, "{output}");
    assert_eq!(
        output["coverage"]["duplicate_screen_routes"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{output}"
    );
    let markdown = fs::read_to_string(p("map/UIMAP.md")).unwrap();
    assert!(markdown.contains("first&amp;root") && markdown.contains("GET /api/appointments/:id"));
    let svg_text = fs::read_to_string(&svg).unwrap();
    assert!(
        svg_text.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"")
            && svg_text.trim_end().ends_with("</svg>")
    );
    assert!(svg_text.contains("first&amp;root") && svg_text.contains("map &amp; lab"));
    #[cfg(target_os = "macos")]
    assert!(
        Command::new("/usr/bin/xmllint")
            .args(["--noout", &svg])
            .status()
            .unwrap()
            .success()
    );

    let audit = p("audit");
    run_cli(
        &[
            "run", "--no-axe", "--config", &initial, "--chrome", &chrome, "--out", &audit,
        ],
        0,
    );
    let baseline = p("baseline.json");
    run_cli(
        &[
            "baseline",
            "--report",
            &p("audit/report.json"),
            "--out",
            &baseline,
        ],
        0,
    );
    let text = fs::read_to_string(&baseline).unwrap();
    assert!(
        !text.contains("screenshot")
            && !text.contains("started_at")
            && text.contains("GET /api/appointments/:id")
    );
    let mut report = read_json(p("audit/report.json"));
    report["pages"][0]["request_count"] = serde_json::json!(100);
    fs::write(p("head.json"), serde_json::to_vec(&report).unwrap()).unwrap();
    run_cli(
        &[
            "diff",
            "--baseline",
            &baseline,
            "--head",
            &p("head.json"),
            "--out",
            &p("diff"),
        ],
        1,
    );
    assert_eq!(
        read_json(p("diff/diff.json"))["regressions"][0]["rule"],
        "request_count"
    );
    assert!(std::path::Path::new(&p("diff/diff.html")).is_file());

    let explore = p("explore");
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args([
            "explore",
            "--url",
            &base,
            "--chrome",
            &chrome,
            "--out",
            &explore,
            "--max-routes",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = read_json(p("explore/report.json"));
    let pages = report["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 3, "{report}");
    assert!(
        pages.iter().any(|page| page["tab"] == "Diagram"),
        "{report}"
    );
    assert!(std::path::Path::new(&p("explore/sheet.html")).is_file());
    assert!(!server.requests.lock().unwrap().iter().any(|path| matches!(
        path.as_str(),
        "GET /delete" | "GET /tab-revoked" | "POST /should-not-mutate"
    )));
}

fn run_explore(
    chrome: &str,
    server: &Server,
    out: &std::path::Path,
    config: Option<&std::path::Path>,
) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args([
            "explore",
            "--chrome",
            chrome,
            "--url",
            &format!("http://{}", server.address),
            "--max-routes",
            "2",
        ])
        .arg("--out")
        .arg(out)
        .args(
            config
                .into_iter()
                .flat_map(|path| ["--config", path.to_str().unwrap()]),
        )
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    read_json(out.join("report.json"))
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn explore_prevents_popup_post_from_script_and_native_anchor() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page(
            r#"
            <div role="tablist" aria-label="Views">
              <button id="open-preview" type="button" role="tab" aria-selected="false">Preview</button>
              <a role="tab" aria-selected="false" href="/other-window" target="_blank">Other view</a>
            </div>
            <script>
                document.querySelector('#open-preview').onclick = () => {
                    const result = window.open('/popup', '_blank');
                    if (result === null) fetch('/open-blocked');
                    const link = document.createElement('a');
                    link.href = '/native-popup';
                    link.target = '_blank';
                    link.rel = 'noopener';
                    // A detached anchor has no document capture listener on its event path.
                    link.click();
                    fetch('/tab-executed');
                    document.querySelector('h1').textContent = 'Preview active';
                };
            </script>
        "#,
        ),
        "GET /popup" | "GET /native-popup" | "GET /other-window" => page(
            r#"<script>
            fetch('/child-script'); fetch('/child-write',{method:'POST'});
        </script>"#,
        ),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let report = run_explore(&chrome, &server, dir.path(), None);
    assert_eq!(report["pages"][1]["tab"], "Preview", "{report}");
    let log = server.requests.lock().unwrap();
    assert!(
        log.iter().any(|entry| entry == "GET /tab-executed"),
        "{log:?}"
    );
    assert!(
        log.iter().any(|entry| entry == "GET /open-blocked"),
        "{log:?}"
    );
    assert!(
        !log.iter().any(|entry| entry.starts_with("POST ")
            || matches!(
                entry.as_str(),
                "GET /child-script" | "GET /popup" | "GET /native-popup" | "GET /other-window"
            )),
        "{log:?}"
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn explore_blocks_external_fetch_xhr_scripts_images_and_redirects() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let remote = Server::start(|_| response("200 OK", "Access-Control-Allow-Origin: *\r\n", ""));
    let origin = format!("http://{}", remote.address);
    let server = Server::start(move |request| match request {
        "GET /" => page(&format!(
            r#"
            <img src="{origin}/external-image" width="32" height="32" alt="External">
            <script src="{origin}/external-script"></script>
            <script>
                fetch('{origin}/external-fetch').catch(()=>{{}});
                const xhr = new XMLHttpRequest();
                xhr.open('GET','{origin}/external-xhr');
                xhr.send();
                fetch('/redirect').catch(()=>{{}});
                fetch('/same-origin');
            </script>
        "#
        )),
        "GET /redirect" => response(
            "302 Found",
            &format!("Location: {origin}/external-redirect\r\n"),
            "",
        ),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let report = run_explore(&chrome, &server, dir.path(), None);
    assert_eq!(report["pages"][0]["headings"][0], "Test page");
    let metrics = &report["pages"][0]["metrics"];
    assert_eq!(metrics["js_transfer_kb"], 0.0);
    assert_eq!(metrics["loaded_js_chunks"], serde_json::json!([]));
    let failures = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            matches!(
                finding["rule"].as_str(),
                Some("broken_asset" | "broken_image" | "console_or_csp_error")
            )
        })
        .collect::<Vec<_>>();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(report["summary"]["errors"], 0, "{report}");
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == "GET /same-origin")
    );
    assert!(
        remote.requests.lock().unwrap().is_empty(),
        "{:?}",
        *remote.requests.lock().unwrap()
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn explore_reports_genuine_same_origin_failures() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page(
            r#"
            <img src="/missing-image" width="32" height="32" alt="Missing">
            <script src="/unavailable-script"></script>
            <script>console.error("genuine application error");</script>
        "#,
        ),
        "GET /missing-image" => response("404 Not Found", "", ""),
        "GET /unavailable-script" => response("503 Service Unavailable", "", ""),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let report = run_explore(&chrome, &server, dir.path(), None);
    let findings = report["findings"].as_array().unwrap();
    for path in ["/missing-image", "/unavailable-script"] {
        assert!(
            findings
                .iter()
                .any(|f| f["rule"] == "broken_asset" && f["selector"] == path),
            "{report}"
        );
    }
    assert!(
        findings.iter().any(|f| f["rule"] == "broken_image"
            && f["actual"].as_str().unwrap().contains("/missing-image")),
        "{report}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule"] == "console_or_csp_error"
                && f["actual"] == "genuine application error"),
        "{report}"
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn explore_and_setup_skip_revocation_label() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page(
            r#"
            <div role="tablist" aria-label="Действия">
              <button id="revoke" type="button" role="tab" aria-selected="false">Отозвать доступ</button>
              <button id="details" type="button" role="tab" aria-selected="false">Подробнее</button>
            </div>
            <script>
                document.querySelector('#revoke').onclick = () => fetch('/revocation-clicked');
                document.querySelector('#details').onclick = () => {
                    document.querySelector('h1').textContent = 'Подробности';
                    fetch('/details-clicked');
                };
            </script>
        "#,
        ),
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    fs::write(
        &config,
        format!(
            r#"
        name = "safe tabs"
        base_url = "http://{}"
        [setup]
        steps = [{{ role = "tab", name = "Отозвать доступ", optional = true }}]
    "#,
            server.address
        ),
    )
    .unwrap();
    let report = run_explore(&chrome, &server, dir.path(), Some(&config));
    assert_eq!(report["pages"][1]["tab"], "Подробнее", "{report}");
    let log = server.requests.lock().unwrap();
    assert!(
        log.iter().any(|entry| entry == "GET /details-clicked"),
        "{log:?}"
    );
    assert!(
        !log.iter().any(|entry| entry == "GET /revocation-clicked"),
        "{log:?}"
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn waits_for_readable_no_store_post_without_waiting_for_unread_body() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let held = Arc::new(Mutex::new(Vec::new()));
    let connections = held.clone();
    let server = Server::serve(move |request, stream| {
        let reply = match request {
            "GET /read" => page(
                r#"<script>
                fetch('/late-bytes',{method:'POST'}).then(response=>response.json()).then(() => {
                    document.querySelector('h1').textContent = 'Complete';
                });
            </script>"#,
            ),
            "GET /ignore" => page(
                r#"<script>
                fetch('/ignored-body',{method:'POST'}).then(response => {
                    if (response.status === 200 && !response.bodyUsed) document.querySelector('h1').textContent = 'Headers only';
                });
            </script>"#,
            ),
            "POST /late-bytes" | "POST /ignored-body" => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n\r\n").unwrap();
                if request == "POST /late-bytes" {
                    thread::sleep(Duration::from_millis(1250));
                    "{}".into()
                } else {
                    connections
                        .lock()
                        .unwrap()
                        .push(stream.try_clone().unwrap());
                    String::new()
                }
            }
            _ => response("204 No Content", "", ""),
        };
        let _ = stream.write_all(reply.as_bytes());
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [[routes]]
        id = "read"
        path = "/read"
        [[routes]]
        id = "ignore"
        path = "/ignore"
    "#,
    );
    assert_eq!(report["pages"][0]["headings"][0], "Complete", "{report}");
    assert_eq!(
        report["pages"][1]["headings"][0], "Headers only",
        "{report}"
    );
    assert!(
        rules(&report, "read").is_empty() && rules(&report, "ignore").is_empty(),
        "{report}"
    );
    assert!(!held.lock().unwrap().is_empty());
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn new_main_document_discards_stalled_asset_from_previous_loader() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let held = Arc::new(Mutex::new(Vec::new()));
    let connections = held.clone();
    let server = Server::serve(move |request, stream| {
        let reply = match request {
            "GET /jump" => page(
                r#"<img src="/canceled.png" alt="Old" width="10" height="10">
                <script src="/old-CzjbuqEx.js"></script>
                <script>setTimeout(() => location.href = '/next', 100)</script>"#,
            ),
            "GET /next" => page(
                r#"<script>
                document.querySelector('h1').textContent = 'Next'; fetch('/landed');
            </script>"#,
            ),
            "GET /old-CzjbuqEx.js" => response(
                "200 OK",
                "Content-Type: text/javascript\r\n",
                "window.oldLoader = true;",
            ),
            "GET /canceled.png" => {
                connections
                    .lock()
                    .unwrap()
                    .push(stream.try_clone().unwrap());
                String::new()
            }
            _ => response("204 No Content", "", ""),
        };
        let _ = stream.write_all(reply.as_bytes());
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [[routes]]
        id = "jump"
        path = "/jump"
        ready_selector = "main"
    "#,
    );
    assert!(!held.lock().unwrap().is_empty());
    assert_eq!(report["pages"][0]["headings"][0], "Next", "{report}");
    assert!(
        report["pages"][0]["final_url"]
            .as_str()
            .unwrap()
            .ends_with("/next")
    );
    assert!(rules(&report, "jump").is_empty(), "{report}");
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == "GET /old-CzjbuqEx.js")
    );
    let metrics = &report["pages"][0]["metrics"];
    assert_eq!(metrics["js_transfer_kb"], 0.0);
    assert_eq!(metrics["loaded_js_chunks"], serde_json::json!([]));
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn duplicate_coverage_groups_three_distinct_non_redirected_urls() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /copy1" | "GET /copy2" | "GET /copy3" => {
            page(r#"<dialog open aria-label="Login">Sign in</dialog>"#)
        }
        _ => response("204 No Content", "", ""),
    });
    let (_, report) = run(
        &chrome,
        &server,
        r#"
        [[routes]]
        id = "copy1"
        path = "/copy1"
        [[routes]]
        id = "copy2"
        path = "/copy2"
        [[routes]]
        id = "copy3"
        path = "/copy3"
    "#,
    );
    assert_eq!(
        report["summary"]["coverage"],
        serde_json::json!({
            "total_pages":3, "unique_screens":1, "blocked_by_modal":3,
            "duplicate_screen_routes":["copy1","copy2","copy3"],
        }),
        "{report}"
    );
    for (index, page) in report["pages"].as_array().unwrap().iter().enumerate() {
        assert!(
            page["final_url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/copy{}", index + 1))
        );
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn masks_setup_secrets_in_urls_artifacts_and_screenshot_pixels() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| match request {
        "GET /" => page("<p>First visit</p>"),
        "GET /secret" | "GET /reference" => {
            let reference = request == "GET /reference";
            page(&format!(
                r#"
                <style>h1 {{overflow-wrap:anywhere}}</style><p id="cookie"></p><input aria-label="Storage"><textarea aria-label="Decoded"></textarea>
                {asset}
                <script>
                    const reference = {reference}, marker = '[REDACTED]';
                    const token = localStorage.getItem('seed') || marker;
                    const sid = document.cookie.match(/sid=([^;]+)/)?.[1] || marker;
                    const h = document.querySelector('h1'), p = document.querySelector('#cookie');
                    const shownToken = encodeURIComponent(token).replace('%2B', '+');
                    h.textContent = reference ? marker : shownToken;
                    p.textContent = reference ? marker : sid;
                    document.querySelector('input').value = reference ? marker : token;
                    document.querySelector('textarea').value = reference ? marker : decodeURIComponent(sid);
                    if (!reference && token !== marker && sid !== marker) {{
                        document.title = new URLSearchParams({{q:token}}).toString();
                        history.replaceState(null,'','?keep=yes&unknown='+encodeURIComponent(token)+'&'
                            +new URLSearchParams({{alsoUnknown:token,access_token:'unconfigured-token-marker'}})
                            +'#/panel?api_key=unconfigured-key-marker&tab=kept');
                        console.error(sid + ' ' + encodeURIComponent(token));
                        let masked = false;
                        new MutationObserver(() => {{
                            if (h.textContent === marker) masked = true;
                            if (masked && h.textContent === shownToken) fetch('/restored');
                        }}).observe(h, {{subtree:true,characterData:true,childList:true}});
                    }}
                </script>
            "#,
                asset = if reference {
                    ""
                } else {
                    r#"<script src="/assets/cookie%2bsynthetic-CzjbuqEx.js"></script>"#
                },
            ))
        }
        "GET /assets/cookie%2bsynthetic-CzjbuqEx.js" => {
            response("200 OK", "Content-Type: text/javascript\r\n", "// no-op")
        }
        _ => response("204 No Content", "", ""),
    });
    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let config = |route: &str, setup: &str| {
        format!(
            r#"
        name = "secrets"
        base_url = "http://{address}"
        viewports = ["360x800"]
        {setup}
        [[routes]]
        id = "screen"
        path = "/{route}"
    "#,
            address = server.address
        )
    };
    fs::write(
        p("secret.toml"),
        config(
            "secret",
            r#"
        [setup]
        capture_first_visit = true
        local_storage = {seed="stored secret+/value"}
        cookies = [{name="sid",value="cookie%2bsynthetic"}]
    "#,
        ),
    )
    .unwrap();
    fs::write(p("reference.toml"), config("reference", "")).unwrap();
    run_cli(
        &[
            "run",
            "--no-axe",
            "--chrome",
            &chrome,
            "--config",
            &p("secret.toml"),
            "--out",
            &p("run"),
        ],
        1,
    );
    run_cli(
        &[
            "run",
            "--no-axe",
            "--chrome",
            &chrome,
            "--config",
            &p("reference.toml"),
            "--out",
            &p("reference"),
        ],
        0,
    );
    run_cli(
        &[
            "map",
            "--chrome",
            &chrome,
            "--config",
            &p("secret.toml"),
            "--out",
            &p("map"),
        ],
        0,
    );
    run_cli(
        &[
            "baseline",
            "--report",
            &p("run/report.json"),
            "--out",
            &p("baseline.json"),
        ],
        0,
    );

    let markers = [
        "stored secret+/value",
        "stored%20secret%2B%2Fvalue",
        "stored+secret%2B%2Fvalue",
        "cookie%2bsynthetic",
        "cookie+synthetic",
        "cookie%2Bsynthetic",
        "unconfigured-token-marker",
        "unconfigured-key-marker",
    ];
    for artifact in [
        "run/report.json",
        "run/sheet.html",
        "map/uimap.json",
        "map/UIMAP.md",
        "map/uimap.svg",
        "baseline.json",
    ] {
        let text = fs::read_to_string(p(artifact)).unwrap();
        for marker in markers {
            assert!(
                !text.contains(marker),
                "{artifact} leaks a synthetic marker"
            );
        }
    }
    let report = read_json(p("run/report.json"));
    assert_eq!(
        report["pages"][0]["final_url"],
        format!("http://{}/secret?keep=yes#/panel?tab=kept", server.address)
    );
    assert!(
        report["pages"][0]["headings"][0]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );
    let metrics = &report["pages"][0]["metrics"];
    assert_eq!(
        metrics["loaded_js_chunks"],
        serde_json::json!(["assets/[REDACTED].js"])
    );
    assert_eq!(
        metrics["js_chunk_transfer_bytes"][0]["chunk"],
        "assets/[REDACTED].js"
    );
    let screenshot = report["pages"][0]["screenshot"].as_str().unwrap();
    let actual_bytes = fs::read(p(&format!("run/{screenshot}"))).unwrap();
    let reference_bytes = fs::read(p(&format!("reference/{screenshot}"))).unwrap();
    let actual = image::load_from_memory(&actual_bytes).unwrap().to_rgba8();
    let reference = image::load_from_memory(&reference_bytes)
        .unwrap()
        .to_rgba8();
    assert_eq!(actual.dimensions(), reference.dimensions());
    let different = actual
        .pixels()
        .zip(reference.pixels())
        .filter(|(a, b)| a != b)
        .count();
    assert_eq!(
        different, 0,
        "redacted capture must match a preview rendered with placeholders"
    );
    let sheet = fs::read_to_string(p("run/sheet.html")).unwrap();
    assert!(sheet.contains(&STANDARD.encode(actual_bytes)));
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request == "GET /restored")
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn tracks_bundle_transfer_and_detects_a_lazy_chunk_leak() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let leak = Arc::new(AtomicBool::new(false));
    let leak_for_server = leak.clone();
    let js_headers = "Content-Type: text/javascript\r\nCache-Control: no-store\r\n";
    let server = Server::start(move |request| match request {
        "GET /" | "GET /heavy" => page(&format!(
            r#" <a href="/heavy">Open heavy view</a>
                <link rel="stylesheet" href="/style.css">
                <script>window.forceHeavy = {};</script>
                <script defer src="/app-a1b2c3d4.js?cache=ignored"></script>"#,
            leak_for_server.load(Ordering::Relaxed),
        )),
        "GET /app-a1b2c3d4.js?cache=ignored" => response(
            "200 OK",
            js_headers,
            &format!(
                r#" (async () => {{
                if (location.pathname === '/heavy' || window.forceHeavy) await import('/heavy-9f8e7d6c.js');
                document.querySelector('main').dataset.ready = 'yes';
            }})(); /*{}*/"#,
                "x".repeat(40 * 1024),
            ),
        ),
        "GET /heavy-9f8e7d6c.js" => response(
            "200 OK",
            js_headers,
            &format!("export const value = true; /*{}*/", "x".repeat(60 * 1024)),
        ),
        "GET /style.css" => response(
            "200 OK",
            "Content-Type: text/css\r\nCache-Control: no-store\r\n",
            &format!(
                "a {{text-decoration: underline}} /*{}*/",
                "x".repeat(4 * 1024)
            ),
        ),
        _ => response("204 No Content", "", ""),
    });

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bundles.toml");
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    let map = dir.path().join("map");
    let diff = dir.path().join("diff");
    let baseline = dir.path().join("baseline.json");
    fs::write(
        &config,
        format!(
            r#"
name = "Bundle fixture"
base_url = "http://{}"
viewports = ["1440x900"]
themes = ["dark"]
[timeouts]
network_quiet_ms = 80
step_timeout_ms = 4000
[thresholds]
max_js_transfer_kb = 75.0
max_chunk_kb = 50.0
[[routes]]
id = "home"
path = "/"
ready_selector = "main[data-ready]"
forbidden_initial_chunks = ["heavy.js"]
[[routes]]
id = "heavy"
path = "/heavy"
ready_selector = "main[data-ready]"
"#,
            server.address
        ),
    )
    .unwrap();
    let config = config.to_str().unwrap();
    let before = before.to_str().unwrap();
    let after = after.to_str().unwrap();
    let map = map.to_str().unwrap();
    let diff = diff.to_str().unwrap();
    let baseline = baseline.to_str().unwrap();
    let run_bundle = |out, exit| {
        run_cli(
            &[
                "run", "--no-axe", "--chrome", &chrome, "--config", config, "--out", out,
            ],
            exit,
        )
    };
    run_bundle(before, 0);
    let initial = read_json(format!("{before}/report.json"));
    let home = &initial["pages"][0]["metrics"];
    let heavy = &initial["pages"][1]["metrics"];
    assert_eq!(home["loaded_js_chunks"], serde_json::json!(["app.js"]));
    assert_eq!(
        heavy["loaded_js_chunks"],
        serde_json::json!(["app.js", "heavy.js"])
    );
    let assert_kb = |value: &Value, size| {
        let kb = value.as_f64().unwrap();
        assert!(
            (size..size + 1.0).contains(&kb),
            "{size} KB expected, got {kb}"
        );
        assert!((kb * 10.0 - (kb * 10.0).round()).abs() < 1e-8, "{kb}");
    };
    assert_kb(&home["js_transfer_kb"], 40.0);
    assert_kb(&heavy["js_transfer_kb"], 100.0);
    assert_kb(&heavy["max_chunk_kb"], 60.0);
    assert_kb(&home["css_transfer_kb"], 4.0);
    assert_eq!(home["js_transfer_kb"], home["max_chunk_kb"]);
    assert!(!rules(&initial, "home").contains(&"lazy_chunk_leaked".into()));
    let budgets: Vec<_> = initial["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "bundle_budget_exceeded")
        .collect();
    assert_eq!(budgets.len(), 2);
    assert!(
        budgets
            .iter()
            .all(|finding| finding["route_id"] == "heavy" && finding["severity"] == "warning")
    );

    run_cli(
        &["map", "--chrome", &chrome, "--config", config, "--out", map],
        0,
    );
    let mapped = read_json(format!("{map}/uimap.json"));
    let mapped_home = mapped["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|page| page["route_id"] == "home")
        .unwrap();
    assert_eq!(
        mapped_home["metrics"]["loaded_js_chunks"],
        home["loaded_js_chunks"]
    );
    assert_kb(&mapped_home["metrics"]["js_transfer_kb"], 40.0);
    let markdown = fs::read_to_string(format!("{map}/UIMAP.md")).unwrap();
    assert!(
        markdown.contains("**Bundle transfer**")
            && markdown.contains("**Loaded JS chunks** · app.js, heavy.js")
    );
    run_cli(&["baseline", "--report", before, "--out", baseline], 0);
    let saved = read_json(baseline);
    let saved_home = saved["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|page| page["route_id"] == "home")
        .unwrap();
    for field in [
        "js_transfer_kb",
        "css_transfer_kb",
        "max_chunk_kb",
        "loaded_js_chunks",
    ] {
        assert_eq!(saved_home[field], home[field], "{field}");
    }

    leak.store(true, Ordering::Relaxed);
    run_bundle(after, 1);
    let leaked = read_json(format!("{after}/report.json"));
    let errors: Vec<_> = leaked["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "lazy_chunk_leaked")
        .collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["route_id"], "home");
    assert_eq!(errors[0]["selector"], "heavy.js");
    assert_eq!(errors[0]["severity"], "error");
    run_cli(
        &[
            "diff",
            "--baseline",
            baseline,
            "--head",
            after,
            "--out",
            diff,
        ],
        1,
    );
    let changes = read_json(format!("{diff}/diff.json"));
    let growth = changes["regressions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "bundle_js_growth")
        .unwrap();
    assert_eq!(growth["route_id"], "home");
    assert_eq!(growth["severity"], "error");
    assert_eq!(growth["before"], home["js_transfer_kb"]);
    assert_eq!(
        growth["after"],
        leaked["pages"][0]["metrics"]["js_transfer_kb"]
    );
    assert_eq!(
        growth["details"]["new_chunks"],
        serde_json::json!(["heavy.js"])
    );
    let html = fs::read_to_string(format!("{diff}/diff.html")).unwrap();
    assert!(html.contains("bundle_js_growth") && html.contains("heavy.js"));
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn keeps_named_component_chunks_separate_across_baseline_diff() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let revision = Arc::new(Mutex::new((false, false)));
    let server_revision = revision.clone();
    let script = |kb: usize| {
        let headers = "Content-Type: text/javascript\r\nCache-Control: no-store\r\n";
        let size = kb * 1024;
        let body = " ".repeat(size);
        let overhead = response("200 OK", headers, &body).len() - size;
        let reply = response("200 OK", headers, &body[..size - overhead]);
        assert_eq!(reply.len(), size);
        reply
    };
    let server = Server::start(move |request| match request {
        "GET /name" => {
            let (_, card) = *server_revision.lock().unwrap();
            let module = if card { "MyAlerts" } else { "MyOrders" };
            let module = format!(r#"<script src="/assets/bundle-{module}.js"></script>"#);
            let list = r#"<script src="/assets/chunk-UserList.js"></script>"#;
            let card = if card {
                r#"<script src="/assets/chunk-UserCard.js"></script>"#
            } else {
                ""
            };
            page(&format!("{list}{card}{module}"))
        }
        "GET /hash" => {
            let (changed, _) = *server_revision.lock().unwrap();
            let hash = if changed { "C7q9JLHI" } else { "CzjbuqEx" };
            page(&format!(
                r#"<script src="/assets/index-{hash}.js"></script>"#
            ))
        }
        "GET /assets/chunk-UserList.js" => script(70),
        "GET /assets/bundle-MyOrders.js" => script(12),
        "GET /assets/bundle-MyAlerts.js" => script(45),
        "GET /assets/chunk-UserCard.js" => script(40),
        "GET /assets/index-CzjbuqEx.js" | "GET /assets/index-C7q9JLHI.js" => script(50),
        _ => response("204 No Content", "", ""),
    });

    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let config = p("component-chunks.toml");
    let original = p("original");
    let rebuilt = p("rebuilt");
    let leaked = p("leaked");
    let baseline = p("baseline.json");
    let rebuilt_baseline = p("rebuilt-baseline.json");
    let diff = p("diff");
    fs::write(
        &config,
        format!(
            r#"
name = "Named components"
base_url = "http://{}"
viewports = ["1440x900"]
themes = ["dark"]
[timeouts]
network_quiet_ms = 80
step_timeout_ms = 4000
[[routes]]
id = "name"
path = "/name"
forbidden_initial_chunks = ["chunk-UserCard.js"]
[[routes]]
id = "hash"
path = "/hash"
"#,
            server.address
        ),
    )
    .unwrap();
    let run = |out, exit| {
        run_cli(
            &[
                "run", "--no-axe", "--chrome", &chrome, "--config", &config, "--out", out,
            ],
            exit,
        )
    };
    let compare = |head, exit| {
        run_cli(
            &[
                "diff",
                "--baseline",
                &baseline,
                "--head",
                head,
                "--out",
                &diff,
            ],
            exit,
        )
    };
    run(&original, 0);
    run_cli(&["baseline", "--report", &original, "--out", &baseline], 0);
    let initial = read_json(&baseline);
    assert!(
        initial["pages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|page| page["route_id"] == "name"
                && page["loaded_js_chunks"]
                    == serde_json::json!([
                        "assets/bundle-MyOrders.js",
                        "assets/chunk-UserList.js"
                    ]))
    );
    let hash_page = initial["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|page| page["route_id"] == "hash")
        .unwrap();
    assert_eq!(
        hash_page["loaded_js_chunks"],
        serde_json::json!(["assets/index.js"])
    );

    *revision.lock().unwrap() = (true, false);
    run(&rebuilt, 0);
    run_cli(
        &["baseline", "--report", &rebuilt, "--out", &rebuilt_baseline],
        0,
    );
    let rebuilt_pages = read_json(&rebuilt_baseline);
    let rebuilt_hash = rebuilt_pages["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|page| page["route_id"] == "hash")
        .unwrap();
    for field in [
        "loaded_js_chunks",
        "js_chunk_transfer_bytes",
        "js_transfer_kb",
        "max_chunk_kb",
    ] {
        assert_eq!(hash_page[field], rebuilt_hash[field], "{field}");
    }
    {
        let requests = server.requests.lock().unwrap();
        for path in [
            "GET /assets/index-CzjbuqEx.js",
            "GET /assets/index-C7q9JLHI.js",
        ] {
            assert!(requests.iter().any(|request| request == path), "{path}");
        }
    }
    compare(&rebuilt, 0);

    *revision.lock().unwrap() = (true, true);
    run(&leaked, 1);
    let report = read_json(p("leaked/report.json"));
    let metrics = &report["pages"][0]["metrics"];
    assert_eq!(metrics["js_transfer_kb"], 155.0);
    assert_eq!(metrics["max_chunk_kb"], 70.0);
    assert_eq!(
        metrics["loaded_js_chunks"],
        serde_json::json!([
            "assets/bundle-MyAlerts.js",
            "assets/chunk-UserCard.js",
            "assets/chunk-UserList.js"
        ])
    );
    assert_eq!(
        metrics["js_chunk_transfer_bytes"],
        serde_json::json!([
            {"chunk":"assets/bundle-MyAlerts.js","bytes":45.0 * 1024.0},
            {"chunk":"assets/chunk-UserCard.js","bytes":40.0 * 1024.0},
            {"chunk":"assets/chunk-UserList.js","bytes":70.0 * 1024.0},
        ])
    );
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["rule"] == "lazy_chunk_leaked")
        .unwrap();
    assert_eq!(finding["route_id"], "name");
    assert_eq!(finding["selector"], "assets/chunk-UserCard.js");
    assert_eq!(finding["severity"], "error");

    compare(&leaked, 1);
    let changes = read_json(p("diff/diff.json"));
    let growth = &changes["regressions"][0];
    assert_eq!(changes["summary"]["regressions"], 1);
    assert_eq!(growth["rule"], "bundle_js_growth");
    assert_eq!(growth["before"], 82.0);
    assert_eq!(growth["after"], 155.0);
    assert_eq!(
        growth["details"]["new_chunks"],
        serde_json::json!(["assets/bundle-MyAlerts.js", "assets/chunk-UserCard.js"])
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn cold_setup_routes_record_wire_and_decoded_sizes_and_filter_outputs() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    // gzip of CSS/JS comments containing 2,048 and 4,096 repeated characters.
    let server = Server::serve(|request, stream| {
        let (kind, body): (&str, &[u8]) = match request {
            "GET /app-deadbeef.js" => (
                "text/javascript",
                &[
                    31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 237, 193, 65, 17, 0, 0, 12, 2, 160, 62, 126,
                    172, 183, 248, 246, 216, 1, 205, 1, 0, 0, 0, 239, 165, 3, 174, 231, 37, 3, 4,
                    16, 0, 0,
                ],
            ),
            "GET /theme.css" => (
                "text/css",
                &[
                    31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 211, 215, 170, 28, 5, 163, 96, 20, 140, 130,
                    81, 48, 10, 70, 193, 136, 3, 90, 250, 0, 224, 21, 212, 60, 4, 8, 0, 0,
                ],
            ),
            _ => {
                let body = page(
                    r#"
<link rel="stylesheet" href="/theme.css">
<script src="/app-deadbeef.js"></script>
<script>console.error(localStorage.getItem('token') + ' 10%\nsecond line')</script>
"#,
                );
                stream.write_all(body.as_bytes()).unwrap();
                return;
            }
        };
        write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {kind}\r\nContent-Encoding: gzip\r\nCache-Control: public, max-age=3600\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
        stream.write_all(body).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let output = dir.path().join("report");
    let quality = dir.path().join("quality.json");
    let base = format!(
        r#"
name = "Cold assets"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
[thresholds]
max_js_transfer_kb = 0.0
[setup.local_storage]
token = "never-print-me"
[[routes]]
id = "home"
path = "/"
[[routes]]
id = "next"
path = "/next"
"#,
        server.address
    );
    let waiver = r#"
[[ignore]]
rule = "bundle_budget_exceeded"
route = "/next"
viewport = "1440x900"
theme = "dark"
match = "JS_TRANSFER_KB"
reason = "Tracked locally"
expires = "2099-12-31"
"#;
    fs::write(&config, format!("{base}{waiver}")).unwrap();
    let run = |mode: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_poke"));
        command
            .arg(mode)
            .args(["--chrome", &chrome, "--config"])
            .arg(&config)
            .arg("--out")
            .arg(&output);
        if matches!(mode, "run" | "layout") {
            command.arg("--no-axe");
        }
        if mode != "map" {
            command
                .args(["--annotations", "github", "--gitlab-codequality"])
                .arg(&quality);
        }
        command.output().unwrap()
    };
    for mode in ["run", "layout", "map"] {
        let result = run(mode);
        assert!(
            result.status.code().is_some_and(|code| code <= 1),
            "{:?}",
            result
        );
        let stdout = String::from_utf8_lossy(&result.stdout);
        let filename = if mode == "map" {
            "uimap.json"
        } else {
            "report.json"
        };
        let report = read_json(output.join(filename));
        let pages = report
            .get("pages")
            .or_else(|| report.get("routes"))
            .unwrap()
            .as_array()
            .unwrap();
        assert!(pages.len() >= 2, "{report}");
        for page in pages {
            let metrics = &page["metrics"];
            for (wire, decoded, expected) in [
                ("js_transfer_kb", "js_decoded_kb", 4.0),
                ("css_transfer_kb", "css_decoded_kb", 2.0),
            ] {
                assert!(metrics[wire].as_f64().unwrap() > 0.0, "{metrics}");
                assert!(metrics[wire].as_f64().unwrap() < expected, "{metrics}");
                assert_eq!(metrics[decoded], expected, "{metrics}");
            }
            assert_eq!(metrics["loaded_js_chunks"], serde_json::json!(["app.js"]));
            assert_eq!(metrics["max_chunk_kb"], metrics["js_transfer_kb"]);
        }
        if mode == "map" {
            let markdown = fs::read_to_string(output.join("UIMAP.md")).unwrap();
            assert!(markdown.contains("Bundle decoded") && markdown.contains("JS 4.0 KiB"));
            continue;
        }
        assert_eq!(report["summary"]["suppressed"], 1);
        assert_eq!(report["suppressed"][0]["route_id"], "next");
        assert_eq!(report["suppressed"][0]["reason"], "Tracked locally");
        assert!(!stdout.contains("never-print-me"));
        assert_eq!(stdout.matches("title=bundle_budget_exceeded").count(), 1);
        assert!(
            !fs::read_to_string(&quality)
                .unwrap()
                .contains("never-print-me")
        );
    }
    fs::write(
        &config,
        format!(
            "{base}\n[routes.chaos]\n{}",
            waiver.replace("2099-12-31", "2000-01-01")
        ),
    )
    .unwrap();
    assert_eq!(run("chaos").status.code(), Some(1));
    let report = read_json(output.join("report.json"));
    assert_eq!(report["summary"]["suppressed"], 0);
    assert_eq!(report["findings"][0]["rule"], "ignore_expired");

    fs::write(
        &config,
        format!(
            r#"{base}
[routes.chaos]
focus_selector = "h1"
[[ignore]]
rule = "chaos_focus_lost_resize"
route = "next"
match = "h1"
reason = "Focus is covered by a dedicated test"
"#
        ),
    )
    .unwrap();
    let result = run("chaos");
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    let report = read_json(output.join("report.json"));
    assert_eq!(report["summary"]["suppressed"], 2);
    assert_eq!(report["summary"]["errors"], 0);
    assert_eq!(fs::read_to_string(&quality).unwrap(), "[]");

    let doctor = |with_config: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_poke"));
        command.args(["doctor", "--json", "--chrome", &chrome]);
        if with_config {
            command.arg("--config").arg(&config);
        }
        command.output().unwrap()
    };
    fs::write(
        &config,
        format!("{base}{}", waiver.replace("2099-12-31", "2000-01-01")),
    )
    .unwrap();
    let expired = doctor(true);
    assert_eq!(expired.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&expired.stdout).unwrap();
    assert_eq!(report["config"]["findings"][0]["rule"], "ignore_expired");
    assert_eq!(report["chrome"]["status"], "ok");
    let flavor = if chrome.contains("headless-shell") {
        "chrome-headless-shell"
    } else {
        "chrome"
    };
    assert_eq!(report["chrome"]["flavor"], flavor);
    assert!(!report["chrome"]["version"].as_str().unwrap().is_empty());

    assert_eq!(doctor(false).status.code(), Some(0));
    fs::write(&config, format!("{base}{waiver}")).unwrap();
    assert_eq!(doctor(true).status.code(), Some(0));
    fs::write(
        &config,
        format!("{base}\n[contract]\nopenapi = 'missing.yaml'"),
    )
    .unwrap();
    assert_eq!(doctor(true).status.code(), Some(1));
    fs::write(
        &config,
        format!("{base}{}", waiver.replace("Tracked locally", " ")),
    )
    .unwrap();
    assert_eq!(run("layout").status.code(), Some(2));
    assert_eq!(doctor(true).status.code(), Some(1));
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn setup_redactions_mask_nested_values_and_preserve_ci_schema() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|_| {
        page(
            r#"
<script>
const ticket = localStorage.getItem('ticket');
const token = JSON.parse(localStorage.getItem('serialized')).nested[0].access_token;
const cookie = document.cookie.split('; ').find(pair => pair.startsWith('session=')).slice(8);
const nonce = JSON.parse(decodeURIComponent(cookie)).nonce;
const form = JSON.parse(new URLSearchParams('k=' + localStorage.getItem('form')).get('k')).access_token;
const nested = JSON.parse(JSON.parse(localStorage.getItem('nested')).session).access_token;
const mixed = localStorage.getItem('mixed').replace('+/=', '+%2F=');
console.error('Values', ticket, token, nonce, form, nested, mixed, localStorage.getItem('collision'));
</script>
"#,
        )
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let codequality = dir.path().join("gl.json");
    fs::write(
        &config,
        format!(
            r#"
name = "Redaction fixture"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
[setup.local_storage]
ticket = "q7p"
serialized = '{{"nested":[{{"access_token":"nested-marker-812"}}]}}'
collision = "error"
form = '%7B%22access_token%22%3A+%22FormMarkerR2%22%7D'
nested = '{{"session": "{{\"access_token\": \"JsonStringR2\"}}"}}'
mixed = "setup-mixed-r2+/="
[[setup.cookies]]
name = "session"
value = "%7B%22nonce%22%3A%22cookie-marker-513%22%7D"
[[routes]]
id = "entry"
path = "/"
[[routes]]
id = "second"
path = "/second"
"#,
            server.address
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(["layout", "--chrome", &chrome, "--no-axe", "--config"])
        .arg(&config)
        .arg("--out")
        .arg(dir.path())
        .args(["--annotations", "github", "--gitlab-codequality"])
        .arg(&codequality)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = read_json(dir.path().join("report.json"));
    let errors = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "console_or_csp_error")
        .collect::<Vec<_>>();
    assert_eq!(errors.len(), 2, "{report}");
    for error in errors {
        assert_eq!(error["severity"], "error");
        assert_eq!(error["viewport"], "1440x900");
        assert_eq!(error["theme"], "dark");
        let text = error["actual"].as_str().unwrap();
        assert_eq!(text.matches("[REDACTED]").count(), 7, "{text}");
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout
            .matches("::error title=console_or_csp_error::")
            .count(),
        2,
        "{stdout}"
    );
    let quality = read_json(&codequality);
    assert_eq!(
        quality
            .as_array()
            .unwrap()
            .iter()
            .filter(
                |item| item["check_name"] == "console_or_csp_error" && item["severity"] == "major"
            )
            .count(),
        2
    );
    for text in [
        stdout,
        report.to_string(),
        quality.to_string(),
        fs::read_to_string(dir.path().join("sheet.html")).unwrap(),
    ] {
        for marker in [
            "q7p",
            "nested-marker-812",
            "cookie-marker-513",
            "FormMarkerR2",
            "JsonStringR2",
            "setup-mixed-r2",
        ] {
            assert!(!text.contains(marker), "secret reached output");
        }
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn waived_fatal_navigation_and_zero_checked_pages_remain_exit_two() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|_| page(""));
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let codequality = dir.path().join("gl.json");
    fs::write(
        &config,
        format!(
            r##"
name = "Incomplete audit"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
[timeouts]
step_timeout_ms = 900
network_quiet_ms = 80
[[routes]]
id = "entry"
path = "/"
ready_selector = "#never-present"
[[ignore]]
rule = "route_error"
reason = "Reproduces attempted waiver"
[[ignore]]
rule = "route_timeout"
reason = "Reproduces attempted waiver"
"##,
            server.address
        ),
    )
    .unwrap();
    for mode in ["layout", "chaos"] {
        let mut run = Command::new(env!("CARGO_BIN_EXE_poke"));
        run.args([mode, "--chrome", &chrome, "--config"])
            .arg(&config)
            .arg("--out")
            .arg(dir.path())
            .args(["--annotations", "github", "--gitlab-codequality"])
            .arg(&codequality);
        if mode == "layout" {
            run.arg("--no-axe");
        }
        let output = run.output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let report = read_json(dir.path().join("report.json"));
        assert_eq!(report["summary"]["pages_checked"], 0);
        assert_eq!(report["summary"]["suppressed"], 0);
        let rule = report["findings"][0]["rule"].as_str().unwrap();
        assert!(matches!(rule, "route_error" | "route_timeout"));
        assert_eq!(read_json(&codequality)[0]["check_name"], rule);
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(&format!("::error title={rule}::"))
        );
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn chaos_touch_requires_a_new_surface_and_honors_configured_row_marker() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        let style = match request {
            "GET /zero" => "width:0;height:0;overflow:hidden",
            "GET /offscreen" => "position:fixed;left:-2000px",
            "GET /transparent" => "opacity:0",
            _ => "",
        };
        let spacer = if request == "GET /scroll-only" {
            r#"<div style="height:1200px"></div><div role="tooltip">Visible after scrolling</div>"#
        } else {
            ""
        };
        let action = match request {
            "GET /opens" | "GET /zero" | "GET /offscreen" | "GET /transparent" => {
                "document.querySelector('#new-tip').hidden=false"
            }
            "GET /row-opens" => {
                "document.querySelector('#new-tip').hidden=false;document.querySelector('#row').hidden=false"
            }
            "GET /clone" => {
                "const old = document.querySelector('#old-tip'); old.replaceWith(old.cloneNode(true))"
            }
            "GET /adds-copy" => {
                "const old = document.querySelector('#old-tip'); old.after(old.cloneNode(true))"
            }
            _ => "",
        };
        page(&format!(
            r##"
<div role="tooltip" id="old-tip" style="position:fixed; left:20px; bottom:20px">Already visible</div>
{spacer}
<button id="touch" onclick="{action}">Open</button>
<div role="tooltip" id="new-tip" style="{style}" hidden>New tooltip</div>
<div id="row" hidden>Unexpected row</div>
"##
        ))
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let out = dir.path().to_str().unwrap();
    for (path, selector, leaks, should_fail) in [
        ("/noop", "", false, true),
        ("/opens", "", false, false),
        ("/zero", "", false, true),
        ("/offscreen", "", false, true),
        ("/transparent", "", false, true),
        ("/clone", "", false, true),
        ("/scroll-only", "", false, true),
        ("/adds-copy", "", false, false),
        (
            "/row-opens",
            "touch_popover = \'[role=tooltip]\'\ntouch_row_marker = '#row'",
            true,
            true,
        ),
    ] {
        fs::write(
            &config,
            format!(
                r##"
name = "Touch fixture"
base_url = "http://{}"
[[routes]]
id = "touch"
path = "{path}"
[routes.chaos]
touch_trigger = "#touch"
{selector}
"##,
                server.address
            ),
        )
        .unwrap();
        run_cli(
            &[
                "chaos",
                "--chrome",
                &chrome,
                "--config",
                config.to_str().unwrap(),
                "--out",
                out,
            ],
            i32::from(should_fail),
        );
        let report = read_json(dir.path().join("report.json"));
        let findings = report["findings"].as_array().unwrap();
        if should_fail {
            let touch = findings
                .iter()
                .find(|finding| finding["rule"] == "chaos_touch_leak")
                .unwrap_or_else(|| panic!("{path}: {report}"));
            assert_eq!(
                touch["actual"],
                format!("new popover visible={leaks}, row opened={leaks}")
            );
        } else {
            assert!(findings.is_empty(), "{report}");
        }
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn extra_inspectors_share_layout_artifacts_waivers_and_baseline() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|_| {
        page(r#"<meta http-equiv="Content-Security-Policy" content="script-src 'none'">"#)
    });
    let dir = tempfile::tempdir().unwrap();
    let path = |name| dir.path().join(name);
    let config = path("poke.toml");
    let base = path("baseline.json");
    let out = path("out");
    let quality = path("quality.json");
    fs::write(
        &config,
        format!(
            r#"
name = "Inspector fixture"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
extra_inspectors = ["array.js", "register.js", "function.js"]
[thresholds]
savebar_clearance_px = 22.0
[setup.local_storage]
token = "scrub-this-fixture"
[[routes]]
id = "entry"
path = "/demo"
[[ignore]]
rule = "app_waived"
route = "entry"
reason = "Tracked locally"
"#,
            server.address
        ),
    )
    .unwrap();
    let run = |mode: &str, code| {
        let output = Command::new(env!("CARGO_BIN_EXE_poke"))
            .args([mode, "--chrome", &chrome, "--no-axe", "--config"])
            .arg(&config)
            .arg("--out")
            .arg(&out)
            .args(["--annotations", "github", "--gitlab-codequality"])
            .arg(&quality)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        output
    };
    for file in ["array.js", "register.js", "function.js"] {
        fs::write(path(file), "[]").unwrap();
    }
    run("layout", 0);
    run_cli(
        &[
            "baseline",
            "--report",
            path("out/report.json").to_str().unwrap(),
            "--out",
            base.to_str().unwrap(),
        ],
        0,
    );

    fs::write(
        path("array.js"),
        r#"
        (() => {
            const token = localStorage.getItem('token');
            return [{rule: 'app_layout', selector: '#' + token,
                actual: 'found ' + token, expected: ctx.path,
                rect: {x: 1, y: 2, width: 3, height: 4, ['hidden-' + token]: {rule: token}}}];
        })();
    "#,
    )
    .unwrap();
    fs::write(path("register.js"), r#"
        window.__pokeExtraInspectors.push(ctx => [{
            rule: 'app_warning', severity: 'warning',
            actual: Object.keys(ctx).sort().join(','),
            expected: [ctx.routeId, ctx.viewport, ctx.theme, ctx.thresholds.savebar_clearance_px].join(' ')
        }]);
    "#).unwrap();
    fs::write(
        path("function.js"),
        r#"
        function (ctx) {
            return [{rule: 'app_waived', actual: ctx.routeId}];
        }
    "#,
    )
    .unwrap();

    for mode in ["layout", "run"] {
        let output = run(mode, 1);
        let report = read_json(out.join("report.json"));
        let findings = report["findings"].as_array().unwrap();
        let layout = findings.iter().find(|f| f["rule"] == "app_layout").unwrap();
        let warning = findings
            .iter()
            .find(|f| f["rule"] == "app_warning")
            .unwrap();
        assert_eq!(layout["actual"], "found [REDACTED]");
        assert_eq!(layout["expected"], "/demo");
        assert_eq!(layout["severity"], "error");
        assert_eq!(layout["rect"]["width"], 3);
        assert_eq!(layout["rect"]["hidden-[REDACTED]"]["rule"], "[REDACTED]");
        assert_eq!(warning["severity"], "warning");
        assert_eq!(warning["selector"], "document");
        assert_eq!(warning["actual"], "path,routeId,theme,thresholds,viewport");
        assert_eq!(warning["expected"], "entry 1440x900 dark 22");
        assert_eq!(report["suppressed"][0]["rule"], "app_waived");
        let annotations = String::from_utf8(output.stdout).unwrap();
        assert!(
            annotations.contains("title=app_layout") && annotations.contains("title=app_warning")
        );
        assert!(!annotations.contains("title=app_waived"));
        let sheet = fs::read_to_string(out.join("sheet.html")).unwrap();
        assert!(sheet.contains("app_layout") && sheet.contains("app_warning"));
        let quality = read_json(&quality);
        assert!(
            quality
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["check_name"] == "app_layout" && f["severity"] == "major")
        );
        assert!(
            quality
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["check_name"] == "app_warning" && f["severity"] == "minor")
        );
        for artifact in [
            annotations,
            sheet,
            report.to_string(),
            quality.to_string(),
            String::from_utf8_lossy(&output.stderr).into(),
        ] {
            assert!(!artifact.contains("scrub-this-fixture"));
        }
    }
    let report = out.join("report.json");
    let diff = path("diff");
    let compare = |code| {
        run_cli(
            &[
                "diff",
                "--baseline",
                base.to_str().unwrap(),
                "--head",
                report.to_str().unwrap(),
                "--out",
                diff.to_str().unwrap(),
            ],
            code,
        )
    };
    compare(1);
    let changes = read_json(diff.join("diff.json"));
    let extra = changes["regressions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "extra_inspector_findings")
        .unwrap();
    assert_eq!(
        extra["after"],
        serde_json::json!([
            ["app_layout", "#[REDACTED]", "error"],
            ["app_warning", "document", "warning"]
        ])
    );
    run_cli(
        &[
            "baseline",
            "--report",
            report.to_str().unwrap(),
            "--out",
            base.to_str().unwrap(),
        ],
        0,
    );
    compare(0);

    fs::write(path("array.js"), "throw new Error(localStorage.token)").unwrap();
    fs::write(
        path("register.js"),
        "window.__pokeExtraInspectors.push(() => 42)",
    )
    .unwrap();
    fs::write(
        path("function.js"),
        r#"[
        {rule: 'route_timeout'}, {rule: 'ignore_expired'}, {rule: '   '},
        {rule: 'bad_severity', severity: 'info'}, {rule: 'bad_rect', rect: []},
        {rule: 'bad_selector', selector: 42}, {rule: 'still_runs'}
    ]"#,
    )
    .unwrap();
    let mut toml = fs::read_to_string(&config).unwrap();
    toml.push_str("\n[[ignore]]\nrule = 'extra_inspector_error'\nreason = 'Test'\n");
    fs::write(&config, toml).unwrap();
    run("layout", 1);
    let report = read_json(out.join("report.json"));
    let rules = rules(&report, "entry");
    assert_eq!(
        rules
            .iter()
            .filter(|rule| *rule == "extra_inspector_error")
            .count(),
        8,
        "{report}"
    );
    assert!(rules.contains(&"still_runs".to_owned()));
    assert!(!report.to_string().contains("scrub-this-fixture"));

    fs::remove_file(path("array.js")).unwrap();
    let layout = run("layout", 2);
    assert!(String::from_utf8_lossy(&layout.stderr).contains("extra_inspectors entry 1"));
    let doctor = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args(["doctor", "--json", "--chrome", &chrome, "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(1), "{doctor:?}");
    let json: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert!(
        json["config"]["detail"]
            .as_str()
            .unwrap()
            .contains("extra_inspectors entry 1")
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn extra_inspector_duplicate_severity_is_independent_of_order() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|_| page(""));
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let config = root.join("poke.toml");
    let out = root.join("out");
    let quality = root.join("quality.json");
    let baseline = root.join("baseline.json");
    for severity in ["warning", "error"] {
        fs::write(
            root.join(format!("{severity}.js")),
            format!(r#"[{{rule:"same_check",severity:"{severity}"}}]"#),
        )
        .unwrap();
    }
    for [first, second] in [["warning", "error"], ["error", "warning"]] {
        fs::write(
            &config,
            format!(
                r#"
name = "Inspector severity fixture"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
extra_inspectors = ["{first}.js", "{second}.js"]
[[routes]]
id = "entry"
path = "/"
"#,
                server.address
            ),
        )
        .unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_poke"))
            .args(["layout", "--chrome", &chrome, "--no-axe", "--config"])
            .arg(&config)
            .arg("--out")
            .arg(&out)
            .args(["--annotations", "github", "--gitlab-codequality"])
            .arg(&quality)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let report = out.join("report.json");
        let json = read_json(&report);
        let findings: Vec<_> = json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule"] == "same_check")
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["severity"], "error");
        let stdout = String::from_utf8(result.stdout).unwrap();
        assert_eq!(stdout.matches("::error title=same_check::").count(), 1);
        assert!(!stdout.contains("::warning title=same_check::"));
        let json = read_json(&quality);
        let findings: Vec<_> = json
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["check_name"] == "same_check")
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["severity"], "major");
        run_cli(
            &[
                "baseline",
                "--report",
                report.to_str().unwrap(),
                "--out",
                baseline.to_str().unwrap(),
            ],
            0,
        );
        let json = read_json(&baseline);
        assert_eq!(
            json["pages"][0]["extra_findings"],
            serde_json::json!([["same_check", "document", "error"]])
        );
    }
}

#[path = "browser/savebar.rs"]
mod savebar;

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn overlay_identity_survives_geometry_and_preserves_simultaneous_duplicates() {
    let chrome = env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        let inset = if request == "GET /before" { 64 } else { 80 };
        let second = if request == "GET /duplicates" {
            r#"<button class="save">Second</button>"#
        } else {
            ""
        };
        page(&format!(
            r#"<style>
            button {{ position:absolute; left:{inset}px; top:80px; width:80px; height:40px }}
            #float {{ position:fixed; z-index:30; left:48px; top:70px; width:240px; height:60px }}
            </style><button class="save">Save</button>{second}<div id="float">Overlay</div>"#
        ))
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let layout = |route: &str| {
        let out = dir.path().join(route.trim_start_matches('/'));
        fs::write(
            &config,
            format!(
                r#"name = "overlay smoke"
base_url = "http://{}"
themes = ["light"]
viewports = ["360x800"]
[[routes]]
id = "entry"
path = "{route}"
"#,
                server.address,
            ),
        )
        .unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_poke"))
            .args(["layout", "--no-axe", "--chrome"])
            .arg(&chrome)
            .arg("--config")
            .arg(&config)
            .arg("--out")
            .arg(&out)
            .arg("--gitlab-codequality")
            .arg(out.join("quality.json"))
            .output()
            .unwrap();
        assert_eq!(process.status.code(), Some(1), "{process:?}");
        let report = read_json(out.join("report.json"));
        let overlays: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["rule"] == "overlay_occlusion")
            .cloned()
            .collect();
        (out, overlays)
    };
    let (base, before) = layout("/before");
    let (head, after) = layout("/after");
    assert_eq!(before.len(), 1);
    assert_eq!(after.len(), 1);
    let id = before[0]["id"].as_str().expect("saved overlay ID");
    assert_eq!(after[0]["id"], id);
    assert_ne!(before[0]["actual"], after[0]["actual"]);
    for dir in [&base, &head] {
        let quality = read_json(dir.join("quality.json"));
        assert!(
            quality
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["fingerprint"] == id)
        );
    }
    let out = dir.path().join("diff");
    let compare = |head: &std::path::Path| {
        let process = Command::new(env!("CARGO_BIN_EXE_poke"))
            .args(["diff", "--base"])
            .arg(&base)
            .arg("--head")
            .arg(head)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        assert_eq!(process.status.code(), Some(1), "{process:?}");
        read_json(out.join("diff.json"))
    };
    let comparison = compare(&head);
    let change = &comparison["changed_findings"][0];
    assert_eq!(change["id"], id);
    assert_eq!(change["base"]["actual"], before[0]["actual"]);
    assert_eq!(change["head"]["actual"], after[0]["actual"]);
    assert!(change.get("measurement_change").is_none());
    let (duplicates, observations) = layout("/duplicates");
    assert_eq!(observations.len(), 2);
    assert!(
        observations
            .iter()
            .all(|finding| finding.get("id").is_none())
    );
    let comparison = compare(&duplicates);
    assert_eq!(
        comparison["ambiguous_findings"][0]["head"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn run_preserves_a_second_overlay_occurrence_added_by_chaos() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let loads = std::sync::atomic::AtomicUsize::new(0);
    let server = Server::start(move |request| {
        let (section, wrapper, click) = match request {
            "GET /add" | "GET /reload-add" => (
                "draft",
                "row-before",
                "document.querySelector('.save').after(document.querySelector('.save').cloneNode(true))",
            ),
            "GET /neighbor" => (
                "draft",
                "row-before",
                "let a=document.querySelector('section'), b=a.cloneNode(true); b.id='final'; a.before(b)",
            ),
            "GET /rename" => (
                "draft",
                "row-before",
                "document.querySelector('section div').id='row-after'",
            ),
            "GET /rename-back" => (
                "draft",
                "row-after",
                "document.querySelector('section div').id='row-before'",
            ),
            "GET /rename-uuid" => (
                "draft",
                "row-f01ca80b-c7e8-496a-b2da-e3e5a89cc4f0",
                "document.querySelector('section div').id='row-067b5be1-a219-4304-bbde-36bf226e72fe'",
            ),
            "GET /rename-group" => (
                "draft",
                "row-before",
                "document.querySelector('section').id='renamed'",
            ),
            _ => ("draft", "row-before", ""),
        };
        let section = if request.starts_with("GET /reload-") {
            format!(
                "f01ca80b-c7e8-496a-b2da-{:012x}",
                loads.fetch_add(1, Ordering::Relaxed)
            )
        } else {
            section.to_owned()
        };
        page(&format!(
            r#"<style>
            .save {{position:absolute;left:80px;top:80px;width:80px;height:40px}}
            #float {{position:fixed;left:60px;top:60px;width:220px;height:100px;z-index:35}}
            </style>
            <section id="{section}"><div id="{wrapper}"><button class="save">OK</button></div></section><div id="float">Overlay</div>
            <button id="go" style="position:absolute;top:300px" onclick="{click}">Change</button>"#
        ))
    });
    let dir = tempfile::tempdir().unwrap();

    for (name, route, drawer, expected) in [
        ("one", "/one", false, 1),
        ("add", "/add", false, 2),
        ("one-again", "/one", false, 1),
        ("drawer", "/add", true, 2),
        ("reload-one", "/reload-one", false, 1),
        ("reload-add", "/reload-add", false, 2),
        ("reload-again", "/reload-one", false, 1),
        ("reload-drawer", "/reload-add", true, 2),
        ("neighbor", "/neighbor", false, 2),
        ("other-profile", "/reload-add", false, 2),
        ("rename", "/rename", false, 1),
        ("rename-back", "/rename-back", false, 1),
        ("rename-uuid", "/rename-uuid", false, 1),
        ("rename-group", "/rename-group", true, 1),
    ] {
        let out = dir.path().join(name);
        let drawer = if drawer {
            r##"drawer_trigger = "#go""##
        } else {
            ""
        };
        let config = dir.path().join("overlay.toml");
        let (viewport, theme) = if name == "other-profile" {
            ("1311x790", "light")
        } else {
            ("1440x900", "dark")
        };
        fs::write(
            &config,
            format!(
                r##"name = "duplicate overlay"
base_url = "http://{}"
themes = ["{theme}"]
viewports = ["{viewport}"]
[timeouts]
network_quiet_ms = 80
toast_window_ms = 250
[[routes]]
id = "entry"
path = "{route}"
ready_selector = "main"
{drawer}
[routes.chaos]
mutate_trigger = "#go"
"##,
                server.address,
            ),
        )
        .unwrap();
        run_cli(
            &[
                "run",
                "--no-axe",
                "--chrome",
                &chrome,
                "--config",
                config.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--gitlab-codequality",
                out.join("quality.json").to_str().unwrap(),
            ],
            1,
        );
        let report = read_json(out.join("report.json"));
        if matches!(
            name,
            "add" | "reload-add" | "rename" | "rename-back" | "rename-uuid" | "rename-group"
        ) {
            let chaos = out.join("chaos");
            run_cli(
                &[
                    "chaos",
                    "--chrome",
                    &chrome,
                    "--config",
                    config.to_str().unwrap(),
                    "--out",
                    chaos.to_str().unwrap(),
                ],
                (expected - 1) as i32,
            );
            let chaos = read_json(chaos.join("report.json"));
            assert_eq!(chaos["findings"].as_array().unwrap().len(), expected - 1);
        }
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(report["summary"]["errors"], expected, "{report}");
        assert_eq!(findings.len(), expected, "{report}");
        assert!(
            findings.iter().all(|finding| {
                finding["rule"] == "overlay_occlusion"
                    && finding.get("id").is_some()
                        == (expected == 1 || matches!(name, "neighbor" | "other-profile"))
            }),
            "{report}"
        );
        let quality = read_json(out.join("quality.json"));
        assert_eq!(quality.as_array().unwrap().len(), expected);
        if name == "neighbor" {
            assert_eq!(findings[0]["control_context"], "#draft");
            assert_eq!(findings[1]["control_context"], "#final");
            assert_eq!(findings[0]["actual"], findings[1]["actual"]);
            assert_ne!(findings[0]["id"], findings[1]["id"]);
        }
        if name == "other-profile" {
            assert_eq!(findings[0]["viewport"], "1311x790");
            assert_eq!(findings[0]["theme"], "light");
            assert_eq!(findings[1]["viewport"], "1440x900");
            assert_eq!(findings[1]["theme"], "dark");
        }
    }

    let out = dir.path().join("diff");
    for (before, after, counts) in [
        ("one", "add", [1, 2]),
        ("add", "one-again", [2, 1]),
        ("reload-one", "reload-add", [1, 2]),
        ("reload-add", "reload-again", [2, 1]),
    ] {
        run_cli(
            &[
                "diff",
                "--base",
                dir.path().join(before).to_str().unwrap(),
                "--head",
                dir.path().join(after).to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ],
            1,
        );
        let diff = read_json(out.join("diff.json"));
        assert_eq!(diff["new_findings"], serde_json::json!([]));
        assert_eq!(diff["resolved_findings"], serde_json::json!([]));
        let ambiguous = diff["ambiguous_findings"].as_array().unwrap();
        assert_eq!(ambiguous.len(), 1);
        for (index, side) in ["base", "head"].into_iter().enumerate() {
            assert_eq!(ambiguous[0][side].as_array().unwrap().len(), counts[index]);
        }
        run_cli(
            &[
                "summary",
                "--report",
                out.join("diff.json").to_str().unwrap(),
            ],
            0,
        );
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn map_covers_the_configured_profile_in_order() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        page(&format!(
            r#"<h2>{request}</h2><script>
            const theme = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
            document.querySelector('h2').textContent += ' ' + innerWidth + ' ' + theme;
            </script>"#
        ))
    });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let long_route = "documents-pending-approval-overview";
    for (viewports, themes) in [
        (&["1300x800"][..], &["light"][..]),
        (&["1300x800", "1536x900"][..], &["dark", "light"][..]),
        (&["1536x900", "1300x800"][..], &["light", "dark"][..]),
    ] {
        fs::write(
            &config,
            format!(
                r#"name = "profile"
base_url = "http://{}"
viewports = {viewports:?}
themes = {themes:?}
[timeouts]
network_quiet_ms = 80
[[routes]]
id = "entry"
path = "/"
[[routes]]
id = "{long_route}"
path = "/next"
"#,
                server.address
            ),
        )
        .unwrap();
        let args = [
            "--config",
            config.to_str().unwrap(),
            "--chrome",
            &chrome,
            "--out",
        ];
        let svg = p("map/uimap.svg");
        run_cli(
            &[&["map"][..], &args, &[&p("map"), "--svg", &svg]].concat(),
            0,
        );
        run_cli(&[&["run", "--no-axe"][..], &args, &[&p("run")]].concat(), 0);
        let map = read_json(p("map/uimap.json"));
        let run = read_json(p("run/report.json"));
        let expected: Vec<_> = viewports
            .iter()
            .flat_map(|viewport| {
                themes.iter().flat_map(move |theme| {
                    ["entry", long_route].map(|route| serde_json::json!([route, viewport, theme]))
                })
            })
            .collect();
        for pages in [&map["routes"], &run["pages"]] {
            let pages = pages.as_array().unwrap();
            let actual: Vec<_> = pages
                .iter()
                .map(|page| serde_json::json!([page["route_id"], page["viewport"], page["theme"]]))
                .collect();
            assert_eq!(actual, expected);
            for page in pages {
                let viewport = page["viewport"].as_str().unwrap();
                let theme = page["theme"].as_str().unwrap();
                let path = page["path"].as_str().unwrap();
                let width = viewport.split_once('x').unwrap().0;
                assert_eq!(page["headings"][1], format!("GET {path} {width} {theme}"));
            }
        }
        let markdown = fs::read_to_string(p("map/UIMAP.md")).unwrap();
        let svg = fs::read_to_string(svg).unwrap();
        for row in &expected {
            let route = row[0].as_str().unwrap();
            let viewport = row[1].as_str().unwrap();
            let theme = row[2].as_str().unwrap();
            assert!(markdown.contains(&format!("**{viewport} · {theme}**")));
            let profile = format!(" · {viewport} · {theme}");
            let prefix: String = route.chars().take(44 - profile.chars().count()).collect();
            assert!(svg.contains(&format!("{prefix}{profile}")));
        }
        assert_eq!(map["coverage"], run["summary"]["coverage"]);
        assert_eq!(map["coverage"]["total_pages"], expected.len());
        let svg = p("scan/uimap.svg");
        run_cli(
            &[
                &["scan", "--no-axe"][..],
                &args,
                &[&p("scan"), "--svg", &svg],
            ]
            .concat(),
            0,
        );
        let report = read_json(p("scan/report.json"));
        assert_eq!(report["scan"]["pages_expected"], expected.len());
        assert_eq!(report["summary"], run["summary"]);
        for (page, mapped) in report["pages"]
            .as_array()
            .unwrap()
            .iter()
            .zip(map["routes"].as_array().unwrap())
        {
            for field in [
                "path",
                "viewport",
                "theme",
                "headings",
                "nav_links",
                "api_calls",
            ] {
                assert_eq!(page[field], mapped[field], "{field}");
            }
            assert!(
                dir.path()
                    .join("scan")
                    .join(page["screenshot"].as_str().unwrap())
                    .is_file()
            );
        }
        run_cli(
            &[
                "map",
                "--report",
                &p("scan/report.json"),
                "--out",
                &p("offline"),
                "--svg",
                &p("offline/uimap.svg"),
            ],
            0,
        );
        for name in ["uimap.json", "UIMAP.md", "uimap.svg"] {
            assert_eq!(
                fs::read(p(&format!("scan/{name}"))).unwrap(),
                fs::read(p(&format!("offline/{name}"))).unwrap()
            );
        }
        let mut incomplete = report;
        incomplete["pages"][0]
            .as_object_mut()
            .unwrap()
            .remove("nav_links");
        fs::write(
            p("incomplete.json"),
            serde_json::to_vec(&incomplete).unwrap(),
        )
        .unwrap();
        run_cli(
            &[
                "map",
                "--report",
                &p("incomplete.json"),
                "--out",
                &p("offline"),
            ],
            2,
        );
        assert_eq!(
            read_json(p("offline/uimap.json")),
            read_json(p("scan/uimap.json"))
        );
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn toolbar_compares_outer_semantic_groups_and_real_layout_defects() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        let search = r#"<input type="search" aria-label="Search">"#;
        let button = r#"<button type="button">List</button>"#;
        let toggle = r#"<button type="button" aria-pressed="false">List</button>"#;
        let group = format!(r#"<div role="group"><div>{toggle}{toggle}</div></div>"#);
        let full = r#"<button type="button" style="height:32px">Export</button>"#;
        let actions = format!(r#"<div role="group">{button}{full}</div>"#);
        let contents = format!(
            r#"<div style="width:max-content"><div role="group" style="display:contents">{full}{full}</div></div>"#
        );
        let groups = format!(
            r#"<div role="group" style="width:auto;height:auto;display:flex">
            <div role="group" style="height:28px;display:flex">{toggle}{toggle}</div>
            <div role="group" style="height:32px;display:flex">{toggle}{toggle}</div></div>"#
        );
        let checkbox = r#"<button role="checkbox" aria-checked="false">Select</button>"#;
        let aria_checkbox =
            r#"<span role="checkbox" aria-checked="false" tabindex="0">Select</span>"#;
        let native_checkbox = r#"<input type="checkbox" aria-label="Select another">"#;
        let radio = |outer, inner| {
            format!(
                r#"<div role="radiogroup" aria-label="View" style="height:{outer}px">
                <button role="radio" aria-checked="true" style="height:{inner}px">List</button>
                <button role="radio" aria-checked="false" style="height:{inner}px">Grid</button></div>"#
            )
        };
        let compact_radio = radio(34, 28);
        let large_radio = radio(38, 32);
        let field_case = request.strip_suffix("-reversed").unwrap_or(request);
        let mut field_controls: Vec<&str> = match field_case {
            "GET /mixed" | "GET /mixed-wrap" => vec![&compact_radio, checkbox, full, search],
            "GET /checkboxes" => vec![aria_checkbox, native_checkbox, full, search],
            "GET /mixed-buttons" => vec![checkbox, button, full, search],
            "GET /mixed-outer" => vec![&large_radio, checkbox, full, search],
            _ => Vec::new(),
        };
        if field_case != request {
            field_controls.reverse();
        }
        let controls = match request {
            _ if !field_controls.is_empty() => field_controls.concat(),
            "GET /reverse" => format!(
                r#"{search}<div role="tablist"><button role="tab">One</button><button role="tab">Two</button></div>"#
            ),
            "GET /standalone" => format!("{button}{search}"),
            "GET /actions-first" => format!("{actions}{search}"),
            "GET /actions-last" => format!("{search}{actions}"),
            "GET /contents-first" => format!("{contents}{search}"),
            "GET /contents-last" => format!("{search}{contents}"),
            "GET /groups" => format!("{groups}{full}"),
            "GET /inner-wrap" => format!(
                r#"<div role="radiogroup" aria-label="View" style="flex-wrap:wrap;width:45px"><button role="radio" aria-checked="true">List</button><button role="radio" aria-checked="false">Grid</button></div>{search}"#
            ),
            _ => format!("{group}{search}"),
        };
        let wrapping = match field_case {
            "GET /wrap" | "GET /mixed-wrap" => "width:180px;flex-wrap:wrap",
            _ if !field_controls.is_empty() => "width:360px",
            _ => "",
        };
        let second = if matches!(request, "GET /" | "GET /inner-wrap") {
            format!(r#"<div role="toolbar" style="margin-top:50px">{full}{full}</div>"#)
        } else {
            String::new()
        };
        let outside = match field_case {
            "GET /overlap" => r#"<p id="cover">Outside the landmark</p>"#,
            "GET /mixed" => r#"<p id="cover" style="width:360px">Outside the landmark</p>"#,
            _ => "",
        };
        response(
            "200 OK",
            "Content-Type: text/html; charset=utf-8\r\n",
            &format!(
                r#"<!doctype html><html lang="en"><title>Toolbar</title>
            <style>
            [role=toolbar] {{display:flex;align-items:center;gap:12px;width:280px}}
            [role=toolbar] > div {{height:34px;display:flex;align-items:center}}
            button[role=radio] {{width:43px}}
            button {{height:28px}} input {{height:32px;width:150px;box-sizing:border-box}}
            [role=checkbox], input[type=checkbox] {{width:56px;margin:0}}
            span[role=checkbox] {{height:28px}}
            #cover {{position:fixed;top:50px;left:8px;width:43px;height:120px;z-index:30;background:white}}
            </style><main><h1>Toolbar</h1><div role="toolbar" style="{wrapping}">{controls}</div>{second}</main>{outside}"#
            ),
        )
    });
    let height = Some("control height delta=4px");
    let wrap = Some("wrapped_to_multiple_rows");
    let outer_height = Some("control height delta=6px (min=32, max=38)");
    let cases: &[(&str, &str, &[u32], Option<&str>)] = &[
        ("group", "/", &[34, 32, 32, 32], None),
        ("reverse", "/reverse", &[32, 34], None),
        ("standalone", "/standalone", &[28, 32], height),
        ("actions-first", "/actions-first", &[28, 32, 32], height),
        ("actions-last", "/actions-last", &[32, 28, 32], height),
        ("contents-first", "/contents-first", &[32, 32, 32], None),
        ("contents-last", "/contents-last", &[32, 32, 32], None),
        ("groups", "/groups", &[28, 32, 32], height),
        ("wrap", "/wrap", &[34, 32], wrap),
        ("inner-wrap", "/inner-wrap", &[34, 32, 32, 32], wrap),
        ("overlap", "/overlap", &[34, 32], None),
        ("mixed", "/mixed", &[34, 28, 32, 32], None),
        ("mixed-reversed", "/mixed-reversed", &[32, 32, 28, 34], None),
        ("checkboxes", "/checkboxes", &[28, 32, 32, 32], height),
        (
            "checkboxes-reversed",
            "/checkboxes-reversed",
            &[32, 32, 32, 28],
            height,
        ),
        ("mixed-buttons", "/mixed-buttons", &[28, 28, 32, 32], height),
        (
            "mixed-buttons-reversed",
            "/mixed-buttons-reversed",
            &[32, 32, 28, 28],
            height,
        ),
        (
            "mixed-outer",
            "/mixed-outer",
            &[38, 28, 32, 32],
            outer_height,
        ),
        (
            "mixed-outer-reversed",
            "/mixed-outer-reversed",
            &[32, 32, 28, 38],
            outer_height,
        ),
        ("mixed-wrap", "/mixed-wrap", &[34, 28, 32, 32], wrap),
        (
            "mixed-wrap-reversed",
            "/mixed-wrap-reversed",
            &[32, 32, 28, 34],
            wrap,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("poke.toml");
    let mut profile = format!(
        r#"name = "toolbar"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
[timeouts]
network_quiet_ms = 80
"#,
        server.address
    );
    for (id, path, _, _) in cases {
        profile.push_str(&format!("[[routes]]\nid = {id:?}\npath = {path:?}\n"));
    }
    fs::write(&config, profile).unwrap();
    for command in ["layout", "run"] {
        let out = dir.path().join(command);
        run_cli(
            &[
                command,
                "--chrome",
                &chrome,
                "--config",
                config.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ],
            1,
        );
        let report = read_json(out.join("report.json"));
        let pages = report["pages"].as_array().unwrap();
        let findings = report["findings"].as_array().unwrap();
        for (page, &(id, _, expected_heights, expected_finding)) in pages.iter().zip(cases) {
            assert_eq!(page["route_id"], id);
            let actual: Vec<_> = findings
                .iter()
                .filter(|finding| {
                    finding["route_id"] == id && finding["rule"] == "toolbar_wrap_or_height"
                })
                .map(|finding| finding["actual"].as_str().unwrap())
                .collect();
            assert_eq!(
                actual.len(),
                usize::from(expected_finding.is_some()),
                "{id} {actual:?}"
            );
            if let Some(expected) = expected_finding {
                assert!(actual[0].contains(expected), "{actual:?}");
            }
            let heights: Vec<_> = page["metrics"]["toolbar_controls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|control| control["height"].as_f64().unwrap() as u32)
                .collect();
            assert_eq!(heights, expected_heights, "{command} {id}");
        }
        assert_eq!(report["summary"]["pages_checked"], cases.len());
        for (id, rule, actual) in [
            ("overlap", "overlay_occlusion", "floating #cover"),
            ("overlap", "axe_violation", "region:"),
            ("mixed", "overlay_occlusion", "floating #cover"),
            ("mixed", "axe_violation", "region:"),
            ("mixed-reversed", "overlay_occlusion", "floating #cover"),
            ("mixed-reversed", "axe_violation", "region:"),
        ] {
            assert!(
                findings.iter().any(|finding| finding["route_id"] == id
                    && finding["rule"] == rule
                    && finding["actual"].as_str().unwrap().contains(actual)),
                "{findings:?}"
            );
        }
        for id in ["mixed", "mixed-reversed"] {
            assert!(findings.iter().any(|finding| finding["route_id"] == id
                && finding["rule"] == "overlay_occlusion"
                && finding["selector"] == r#"button[role="checkbox"]"#));
        }
        for (name, route) in [("before.json", "group"), ("after.json", "inner-wrap")] {
            let mut selected = report.clone();
            let mut page = pages
                .iter()
                .find(|page| page["route_id"] == route)
                .unwrap()
                .clone();
            page["route_id"] = serde_json::json!("toolbar");
            selected["pages"] = serde_json::json!([page]);
            fs::write(out.join(name), selected.to_string()).unwrap();
        }
        let diff = out.join("diff");
        run_cli(
            &[
                "diff",
                "--base",
                out.join("before.json").to_str().unwrap(),
                "--head",
                out.join("after.json").to_str().unwrap(),
                "--out",
                diff.to_str().unwrap(),
            ],
            1,
        );
        let changes = read_json(diff.join("diff.json"));
        let geometry = &changes["pages"][0]["dom_geometry_diff"];
        assert_eq!(
            geometry["toolbar_wrapped"],
            serde_json::json!({"base":false,"head":true})
        );
        assert!(geometry.get("toolbar_control_count").is_none());
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn overlay_context_tracks_nested_controls_across_browser_reports() {
    let chrome = env::var("POKE_TEST_CHROME").expect("POKE_TEST_CHROME");
    let server = Server::start(|request| {
        let row = if request == "GET /reverse" {
            "row-c313d61a-75ff-4adf-9786-d0ad2f789ffe"
        } else {
            "row-4d08bcce-e989-452d-9587-81cf2135c074"
        };
        let control = |owner: &str, x: u32, repeats: &str| {
            format!(
                r#"<section id="{owner}" style="left:{x}px"><div id="{row}-{owner}"><button class="save">OK</button>{repeats}</div></section>"#
            )
        };
        let empty = "";
        let a = control("draft", 80, empty);
        let b = r#"<div role="group" id="final" style="left:160px"><button class="save">OK</button></div>"#;
        let root = r#"<button class="save" style="left:80px;top:80px">OK</button>"#;
        let main_id = match request {
            "GET /root-renamed" | "GET /reverse" => r#" id="workspace""#,
            "GET /root-plain" => "",
            _ => r#" id="page""#,
        };
        let controls = match request {
            "GET /reverse" => format!("{b}{}", control("draft", 96, empty)),
            "GET /one" => a,
            "GET /renamed" => format!(
                "{}{}",
                control("review", 80, empty),
                control("final", 176, empty)
            ),

            "GET /moved" => control("draft", 96, empty),
            "GET /repeat" => control("draft", 80, r#"<button class="save">OK</button>"#),
            "GET /redacted" => control("fixture%2Dsecret", 80, empty),
            "GET /root" | "GET /root-renamed" | "GET /root-plain" => root.to_owned(),
            "GET /root-pair" => format!("{root}{root}"),
            "GET /root-control-id" => root.replace("class=", r#"id="action" class="#),
            _ => format!("{a}{b}"),
        };
        response(
            "200 OK",
            "Content-Type: text/html; charset=utf-8\r\n",
            &format!(
                r#"<!doctype html><html lang="en"><title>Context</title><style>
                @layer base, utilities; @layer base {{ body {{margin:0}} main {{min-height:100vh;background:white;color:black}} }}
                section, [role=group] {{position:absolute;top:80px}}
                .save {{position:absolute;width:60px;height:40px}}
                #float {{position:fixed;z-index:30;left:60px;top:60px;width:240px;height:100px}}
                </style><main{main_id}><h1>Test page</h1>{controls}<div id="float">Overlay</div></main>"#
            ),
        )
    });
    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let config = p("poke.toml");
    let audit = |route: &str, command: &str| {
        let out = p(route);
        let quality = p(&format!("{route}/quality.json"));
        fs::write(
            &config,
            format!(
                r#"name = "contextual overlays"
base_url = "http://{}"
themes = ["dark"]
viewports = ["1440x900"]
[timeouts]
network_quiet_ms = 80
[setup.local_storage]
context_fixture = "fixture-secret"
[[routes]]
id = "entry"
path = "/{route}"
"#,
                server.address
            ),
        )
        .unwrap();
        run_cli(
            &[
                command,
                "--no-axe",
                "--chrome",
                &chrome,
                "--config",
                &config,
                "--out",
                &out,
                "--gitlab-codequality",
                &quality,
            ],
            1,
        );
        let report = read_json(p(&format!("{route}/report.json")));
        let quality = read_json(quality);
        let findings = report["findings"].as_array().unwrap().clone();
        assert!(
            findings
                .iter()
                .all(|finding| finding["rule"] == "overlay_occlusion"),
            "{report}"
        );
        assert_eq!(findings.len(), quality.as_array().unwrap().len());
        for (finding, entry) in findings.iter().zip(quality.as_array().unwrap()) {
            if let Some(id) = finding["id"].as_str() {
                assert_eq!(entry["fingerprint"], id);
            }
        }
        findings
    };
    let root = audit("root", "layout");
    let plain = audit("root-plain", "layout");
    let renamed_root = audit("root-renamed", "run");
    assert_eq!(root.len(), 1);
    assert_eq!(plain.len(), 1);
    assert_eq!(renamed_root.len(), 1);
    let root_id = plain[0]["id"].as_str().expect("context-free overlay ID");
    for finding in [&root[0], &renamed_root[0]] {
        assert_eq!(finding["id"], root_id, "{finding}");
        assert!(finding.get("control_context").is_none());
    }
    let pair = audit("root-pair", "layout");
    assert_eq!(pair.len(), 2);
    assert!(
        pair.iter()
            .all(|finding| finding.get("id").is_none() && finding.get("control_context").is_none())
    );
    let own_id = audit("root-control-id", "layout");
    assert_eq!(own_id[0]["selector"], "#action");
    assert!(own_id[0]["id"].is_string());
    assert!(own_id[0].get("control_context").is_none());

    let both = audit("both", "layout");
    assert_eq!(both.len(), 2);
    let primary = both[0]["id"].as_str().expect("distinct primary ID");
    let secondary = both[1]["id"].as_str().expect("distinct secondary ID");
    assert_ne!(primary, secondary);
    assert_eq!(both[0]["control_context"], "#draft");
    assert_eq!(both[1]["control_context"], "#final");
    assert_eq!(both[0]["selector"], both[1]["selector"]);
    let reverse = audit("reverse", "run");
    assert_eq!(reverse[0]["id"], secondary);
    assert_eq!(reverse[1]["id"], primary);
    let renamed = audit("renamed", "layout");
    assert_eq!(renamed[1]["id"], secondary);
    let one = audit("one", "layout");
    assert_eq!(one[0]["id"], primary);
    audit("moved", "layout");
    let repeat = audit("repeat", "layout");
    assert_eq!(repeat.len(), 2);
    assert!(repeat.iter().all(|finding| finding.get("id").is_none()));
    let masked = audit("redacted", "layout");
    assert_eq!(masked.len(), 1);
    assert!(masked[0].get("id").is_none());
    assert_eq!(masked[0]["control_context"], "#[REDACTED]");
    for name in ["report.json", "sheet.html", "quality.json"] {
        let saved = fs::read_to_string(p(&format!("redacted/{name}"))).unwrap();
        assert!(
            !saved.contains("fixture-secret") && !saved.contains("fixture%2Dsecret"),
            "{name}"
        );
    }

    let compare = |base, head| {
        let out = p("diff");
        run_cli(
            &[
                "diff",
                "--base",
                &p(base),
                "--head",
                &p(head),
                "--out",
                &out,
            ],
            1,
        );
        run_cli(&["summary", "--report", &p("diff/diff.json")], 0);
        read_json(p("diff/diff.json"))
    };
    let moved = compare("both", "reverse");
    assert_eq!(
        moved["changed_findings"].as_array().unwrap().len(),
        1,
        "{moved}"
    );
    assert_eq!(moved["changed_findings"][0]["id"], primary);
    assert!(
        fs::read_to_string(p("diff/diff.html"))
            .unwrap()
            .contains(primary)
    );
    assert_eq!(compare("one", "both")["new_findings"][0]["id"], secondary);
    assert_eq!(
        compare("both", "one")["resolved_findings"][0]["id"],
        secondary
    );
    for (base, head) in [("both", "renamed"), ("renamed", "both")] {
        let diff = compare(base, head);
        assert_eq!(diff["changed_findings"].as_array().unwrap().len(), 1);
        assert_eq!(diff["changed_findings"][0]["id"], secondary);
        assert_eq!(diff["ambiguous_findings"].as_array().unwrap().len(), 1);
        assert_eq!(diff["new_findings"], serde_json::json!([]));
        assert_eq!(diff["resolved_findings"], serde_json::json!([]));
        let html = fs::read_to_string(p("diff/diff.html")).unwrap();
        assert!(html.contains("Ambiguous overlay matches (1)"));
        assert!(html.contains("#draft") && html.contains("#review"));
    }
    for (base, head, head_count) in [
        ("one", "repeat", 2),
        ("repeat", "one", 1),
        ("root", "root-pair", 2),
        ("root-pair", "root", 1),
    ] {
        let diff = compare(base, head);
        assert_eq!(
            diff["ambiguous_findings"][0]["head"]
                .as_array()
                .unwrap()
                .len(),
            head_count
        );
        assert_eq!(diff["new_findings"], serde_json::json!([]));
        assert_eq!(diff["resolved_findings"], serde_json::json!([]));
    }
    for (name, modern) in [("both", "reverse"), ("one", "both")] {
        let path = p(&format!("{name}/report.json"));
        let mut legacy = read_json(&path);
        for finding in legacy["findings"].as_array_mut().unwrap() {
            finding.as_object_mut().unwrap().remove("control_context");
            finding.as_object_mut().unwrap().remove("id");
        }
        fs::write(path, legacy.to_string()).unwrap();
        for (base, head) in [(name, modern), (modern, name)] {
            let comparison = compare(base, head);
            assert_eq!(
                comparison["ambiguous_findings"].as_array().unwrap().len(),
                1
            );
            assert_eq!(comparison["new_findings"], serde_json::json!([]));
            assert_eq!(comparison["resolved_findings"], serde_json::json!([]));
        }
    }
    for (base, head) in [("one", "moved"), ("moved", "one")] {
        let comparison = compare(base, head);
        assert_eq!(comparison["changed_findings"].as_array().unwrap().len(), 1);
        assert_eq!(comparison["new_findings"], serde_json::json!([]));
        assert_eq!(comparison["resolved_findings"], serde_json::json!([]));
    }
}
