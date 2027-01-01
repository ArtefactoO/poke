use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};

fn poke() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_poke"));
    command.env("POKE_TEST_CHROME", "/no-chromium-available");
    command
}

fn status(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn report(dir: &Path, file: &str) -> Value {
    serde_json::from_slice(&fs::read(dir.join(file)).unwrap()).unwrap()
}

fn rule(report: &Value, rule: &str) -> bool {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["rule"] == rule)
}

#[test]
fn report_diff_distinguishes_coverage_from_finding_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let out = root.join("diff");
    let base_path = root.join("base.json");
    let head_path = root.join("head.json");
    image::RgbImage::new(1, 1)
        .save(root.join("shot.png"))
        .unwrap();
    let screen = |route: &str, viewport: &str, theme: &str| json!({"route_id":route, "viewport":viewport, "theme":theme});
    let page = |mut screen: Value| {
        screen["screenshot"] = json!("shot.png");
        screen["metrics"] = json!({"overflow_x": 0});
        screen
    };
    let finding = |mut screen: Value, actual: &str| {
        screen["rule"] = json!("toolbar_wrap_or_height");
        screen["severity"] = json!("error");
        screen["actual"] = json!(actual);
        screen
    };
    let audit = |pages: &[Value], findings: &[Value]| {
        json!({"schema_version":1, "summary":{"errors":findings.len()},
               "pages":pages, "findings":findings})
    };
    let compare = |base: &Value, head: &Value, code| {
        fs::write(&base_path, base.to_string()).unwrap();
        fs::write(&head_path, head.to_string()).unwrap();
        status(
            &poke()
                .args(["diff", "--base"])
                .arg(&base_path)
                .arg("--head")
                .arg(&head_path)
                .arg("--out")
                .arg(&out)
                .output()
                .unwrap(),
            code,
        );
    };

    let desktop = screen("orders", "1440x900", "light");
    let mobile = screen("orders", "360x800", "light");
    let dark = screen("orders", "360x800", "dark");
    let renamed = screen("renamed", "360x800", "light");
    let settings = screen("settings", "1440x900", "light");
    let old = finding(desktop.clone(), "old height");
    let new = finding(desktop.clone(), "new height");
    let unchanged = finding(desktop.clone(), "wrapped");
    let skipped = finding(mobile.clone(), "<old & mobile>");
    let added = finding(dark.clone(), "<new & dark>");
    let base = audit(
        &[
            page(desktop.clone()),
            page(mobile.clone()),
            page(settings.clone()),
        ],
        &[old.clone(), unchanged.clone(), skipped.clone()],
    );
    let mut head = audit(
        &[page(settings), page(dark.clone()), page(desktop.clone())],
        &[added.clone(), unchanged, new.clone()],
    );

    compare(&base, &head, 1);
    let changes = report(&out, "diff.json");
    assert_eq!(
        changes["removed_pages"],
        json!([["orders", "360x800", "light"]])
    );
    assert_eq!(
        changes["added_pages"],
        json!([["orders", "360x800", "dark"]])
    );
    assert_eq!(changes["resolved_findings"], json!([old]));
    assert_eq!(changes["new_findings"], json!([new]));
    assert_eq!(
        changes["uncompared_findings"],
        json!({"base":[skipped], "head":[added]})
    );
    let html = fs::read_to_string(out.join("diff.html")).unwrap();
    for escaped in ["&lt;old &amp; mobile&gt;", "&lt;new &amp; dark&gt;"] {
        assert!(html.contains(escaped));
    }
    assert!(html.contains("Uncompared findings from base (1)"));
    assert!(html.contains("Uncompared findings from head (1)"));
    assert!(!html.contains("<new & dark>"));

    head["pages"].as_array_mut().unwrap().reverse();
    compare(&base, &head, 1);
    assert_eq!(report(&out, "diff.json"), changes);
    let fixed = audit(&[page(desktop), page(mobile.clone())], &[]);
    compare(&base, &fixed, 0);
    assert!(
        report(&out, "diff.json")["resolved_findings"]
            .as_array()
            .unwrap()
            .contains(&skipped)
    );

    let base = audit(&[page(mobile)], std::slice::from_ref(&skipped));
    for (only, visual_pairs) in [(dark, 0), (renamed, 1)] {
        let next = finding(only.clone(), "new error");
        let head = audit(&[page(only)], std::slice::from_ref(&next));
        compare(&base, &head, 1);
        let changes = report(&out, "diff.json");
        assert_eq!(changes["pages"].as_array().unwrap().len(), visual_pairs);
        assert_eq!(changes["resolved_findings"], json!([]));
        assert_eq!(changes["new_findings"], json!([]));
        assert_eq!(
            changes["uncompared_findings"],
            json!({"base":[skipped], "head":[next]})
        );
    }

    let files = [out.join("diff.json"), out.join("diff.html")];
    let previous = files.each_ref().map(|file| fs::read(file).unwrap());
    let assert_rejected = |invalid: &Value| {
        for (left, right) in [(invalid, &base), (&base, invalid)] {
            compare(left, right, 2);
            assert_eq!(
                files.each_ref().map(|file| fs::read(file).unwrap()),
                previous
            );
        }
    };
    for rule in ["route_timeout", "route_error", "setup_error"] {
        let mut incomplete = base.clone();
        incomplete["summary"]["pages_checked"] = json!(1);
        incomplete["findings"][0]["rule"] = json!(rule);
        assert_rejected(&incomplete);
        incomplete["pages"] = json!([]);
        assert_rejected(&incomplete);
    }

    let mut invalid = base.clone();
    invalid["summary"]["pages_checked"] = json!(0);
    assert_rejected(&invalid);
    invalid["summary"]["pages_checked"] = json!(1);
    invalid["pages"][0] = Value::Null;
    assert_rejected(&invalid);
    invalid["pages"] = json!([]);
    invalid["summary"]
        .as_object_mut()
        .unwrap()
        .remove("pages_checked");
    assert_rejected(&invalid);
    for checked in [json!(0), json!(-1), json!(1.5), json!("1"), Value::Null] {
        invalid["summary"]["pages_checked"] = checked;
        assert_rejected(&invalid);
    }
}

#[test]
fn report_diff_accepts_completed_audits_without_visual_pages() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let out = root.join("diff");
    let clean = json!({
        "schema_version":1, "summary":{"pages_checked":1, "errors":0}, "pages":[], "findings":[]
    });
    let finding = json!({
        "route_id":"orders", "viewport":"1440x900", "theme":"dark",
        "rule":"chaos_focus_lost_resize", "severity":"error", "actual":"<lost & resized>"
    });
    let mut errors = clean.clone();
    errors["summary"]["errors"] = json!(2);
    errors["findings"] = json!([finding, finding]);
    let mut layout = clean.clone();
    layout["pages"] = json!([{"route_id":"orders", "viewport":"1440x900", "theme":"dark"}]);

    for (base, head) in [
        (&clean, &clean),
        (&clean, &errors),
        (&errors, &clean),
        (&errors, &errors),
        (&clean, &layout),
        (&layout, &clean),
        (&errors, &layout),
        (&layout, &errors),
    ] {
        fs::write(root.join("base.json"), base.to_string()).unwrap();
        fs::write(root.join("head.json"), head.to_string()).unwrap();
        status(
            &poke()
                .current_dir(root)
                .args([
                    "diff",
                    "--base",
                    "base.json",
                    "--head",
                    "head.json",
                    "--out",
                    "diff",
                ])
                .output()
                .unwrap(),
            i32::from(head["summary"]["errors"] == 2),
        );
        let changes = report(&out, "diff.json");
        for field in ["pages", "new_findings", "resolved_findings"] {
            assert_eq!(changes[field], json!([]));
        }
        assert_eq!(
            changes["uncompared_findings"],
            json!({"base":base["findings"], "head":head["findings"]})
        );
        let html = fs::read_to_string(out.join("diff.html")).unwrap();
        assert!(html.contains("New findings (0)"));
        assert!(html.contains("Resolved findings (0)"));
        for (side, input) in [("base", base), ("head", head)] {
            let count = input["findings"].as_array().unwrap().len();
            assert!(html.contains(&format!("Uncompared findings from {side} ({count})")));
        }
        let errors = base["summary"]["errors"].as_u64().unwrap()
            + head["summary"]["errors"].as_u64().unwrap();
        assert_eq!(
            html.matches("&lt;lost &amp; resized&gt;").count() as u64,
            errors
        );
    }
}

#[test]
fn baseline_rejects_incomplete_audits_without_overwriting_the_reference() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let input = root.join("report.json");
    let baseline = root.join("baseline.json");
    let out = root.join("diff");
    let save = |report: &Value| fs::write(&input, report.to_string()).unwrap();
    let export = || {
        poke()
            .arg("baseline")
            .arg("--report")
            .arg(&input)
            .arg("--out")
            .arg(&baseline)
            .output()
            .unwrap()
    };
    let diff = || {
        poke()
            .args(["diff", "--baseline"])
            .arg(&baseline)
            .arg("--head")
            .arg(root)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    let complete = json!({
        "schema_version": 1,
        "pages": [{"route_id": "home", "viewport": "360x800", "theme": "dark", "request_count": 2}],
        "findings": [{"rule": "page_overflow_x", "severity": "error", "route_id": "home"}],
        "summary": {"errors": 1}
    });
    save(&complete);
    status(&export(), 0);
    let reference = fs::read(&baseline).unwrap();
    status(&diff(), 0);
    let mut regressed = complete.clone();
    regressed["pages"][0]["request_count"] = json!(4);
    save(&regressed);
    status(&diff(), 1);
    assert_eq!(
        report(&out, "diff.json")["regressions"][0]["rule"],
        "request_count"
    );
    let diff_files = [out.join("diff.json"), out.join("diff.html")];
    let previous_diff = diff_files.each_ref().map(|file| fs::read(file).unwrap());
    let assert_diff_preserved = || {
        assert_eq!(
            diff_files.each_ref().map(|file| fs::read(file).unwrap()),
            previous_diff
        );
    };

    for rule in ["route_timeout", "route_error", "setup_error"] {
        let mut partial = complete.clone();
        partial["summary"]["pages_checked"] = json!(1);
        partial["findings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"rule": rule, "severity": "error", "route_id": "other"}));
        save(&partial);
        status(&diff(), 2);
        assert_diff_preserved();
        status(&export(), 2);
        assert_eq!(fs::read(&baseline).unwrap(), reference);
    }

    for (pages, checked) in [
        (json!([]), 0),
        (json!([]), 1),
        (complete["pages"].clone(), 0),
    ] {
        let mut empty = complete.clone();
        empty["pages"] = pages;
        empty["summary"]["pages_checked"] = json!(checked);
        save(&empty);
        status(&diff(), 2);
        assert_diff_preserved();
        status(&export(), 2);
        assert_eq!(fs::read(&baseline).unwrap(), reference);
    }

    save(&complete);
    fs::write(&baseline, r#"{"schema_version":1,"pages":[]}"#).unwrap();
    status(&diff(), 2);
    assert_diff_preserved();

    for invalid_page in [
        Value::Null,
        json!("bad"),
        json!(42),
        json!(false),
        json!([]),
    ] {
        let valid_page = &complete["pages"][0];
        for pages in [
            json!([invalid_page]),
            json!([invalid_page, valid_page]),
            json!([valid_page, invalid_page]),
        ] {
            fs::write(&baseline, &reference).unwrap();
            let mut malformed = complete.clone();
            malformed["pages"] = pages.clone();
            save(&malformed);
            status(&export(), 2);
            assert_eq!(fs::read(&baseline).unwrap(), reference);
            status(&diff(), 2);
            assert_diff_preserved();

            save(&complete);
            let malformed_baseline = json!({"schema_version": 1, "pages": pages}).to_string();
            fs::write(&baseline, &malformed_baseline).unwrap();
            status(&diff(), 2);
            assert_diff_preserved();
            assert_eq!(fs::read_to_string(&baseline).unwrap(), malformed_baseline);
        }
    }
}

#[test]
fn contract_reports_drift_and_accepts_parity() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let open = dir.join("openapi.yaml");
    let router = dir.join("router");
    let mock = dir.join("mock");
    let api_ref = dir.join("reference.tsx");
    let uimap = dir.join("uimap.json");
    let out = dir.join("out");
    fs::create_dir(&router).unwrap();
    fs::create_dir(&mock).unwrap();
    fs::write(
        &open,
        "openapi: 3.1.0\npaths:\n  /api/v1/items/{id}/:\n    get: {}\n",
    )
    .unwrap();
    fs::write(
        router.join("ignore_test.go"),
        r#"r.Post("/api/v1/not-production", h)"#,
    )
    .unwrap();
    fs::write(
        mock.join("ignore.spec.ts"),
        r#"const routes = {"GET /api/v1/test": handler}"#,
    )
    .unwrap();
    let run = || {
        poke()
            .arg("contract")
            .arg("--openapi")
            .arg(&open)
            .arg("--router")
            .arg(&router)
            .arg("--mock")
            .arg(&mock)
            .arg("--api-ref")
            .arg(&api_ref)
            .arg("--uimap")
            .arg(&uimap)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    fs::write(
        router.join("router.go"),
        r#"
        mux.HandleFunc("GET /api/v1/items/{name}", h)
        mux.HandleFunc("POST /api/v1/router-only", h)
        mux.HandleFunc("GET /healthz/status", h)
    "#,
    )
    .unwrap();
    fs::write(
        mock.join("server.ts"),
        r#"const routes = {"POST /api/v1/mock-only": handler}"#,
    )
    .unwrap();
    fs::write(
        &api_ref,
        r#"const docs = [{method: 'GET', path: '/api/v1/ref-only'}]"#,
    )
    .unwrap();
    fs::write(
        &uimap,
        r#"{"routes":[{"api_calls":[{"endpoint":"GET /api/v1/ui-only"}]}]}"#,
    )
    .unwrap();
    status(&run(), 1);
    let broken = report(&out, "contract-report.json");
    let markdown = fs::read_to_string(out.join("contract-report.md")).unwrap();
    for finding in [
        "contract_router_openapi_drift",
        "contract_mock_orphan",
        "contract_apiref_orphan",
        "contract_uimap_undocumented",
        "contract_mock_missing",
        "contract_apiref_missing",
    ] {
        assert!(rule(&broken, finding), "{broken}");
        assert!(markdown.contains(finding));
    }
    fs::write(
        router.join("router.go"),
        r#"r.Get("/api/v1/items/:key", h)"#,
    )
    .unwrap();
    fs::write(
        mock.join("server.ts"),
        r#"if (method === "GET" && /^\/api\/v1\/items\/([^/]+)$/.test(path)) { return data; }"#,
    )
    .unwrap();
    fs::write(
        &api_ref,
        r#"const docs = [{path: '/api/v1/items/{key}', method: 'GET'}]"#,
    )
    .unwrap();
    fs::write(
        &uimap,
        r#"{"routes":[{"api_calls":[{"endpoint":"GET /api/v1/items/:id"}]}]}"#,
    )
    .unwrap();
    status(&run(), 0);
    assert_eq!(
        report(&out, "contract-report.json")["summary"]["warnings"],
        0
    );
    status(
        &poke()
            .args(["contract", "--router"])
            .arg(&router)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap(),
        2,
    );
}

#[derive(Default)]
struct Traffic {
    requests: Mutex<Vec<(String, String, String, usize)>>,
    duplicates_now: AtomicUsize,
    duplicates_peak: AtomicUsize,
    regular_writes: AtomicUsize,
}

struct ApiFixture {
    address: std::net::SocketAddr,
    traffic: Arc<Traffic>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl ApiFixture {
    fn start(echo: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let traffic = Arc::new(Traffic::default());
        let stop = Arc::new(AtomicBool::new(false));
        let counters = traffic.clone();
        let stopped = stop.clone();
        let worker = thread::spawn(move || {
            let mut workers = Vec::new();
            for stream in listener.incoming() {
                if stopped.load(SeqCst) {
                    break;
                }
                let traffic = counters.clone();
                let echo = echo.clone();
                workers.push(thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut reader = BufReader::new(&stream);
                    let mut first = String::new();
                    reader.read_line(&mut first).unwrap();
                    let mut first = first.split_whitespace();
                    let method = first.next().unwrap();
                    let path = first.next().unwrap();
                    let mut auth = "unauthenticated";
                    let mut len = 0;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            match name.to_ascii_lowercase().as_str() {
                                "authorization" => auth = "admin",
                                "cookie" if value.trim().starts_with("viewer=") => auth = "viewer",
                                "cookie" => auth = "operator",
                                "content-length" => len = value.trim().parse().unwrap(),
                                _ => {}
                            }
                        }
                    }
                    let mut body = vec![0; len];
                    reader.read_exact(&mut body).unwrap();
                    traffic.requests.lock().unwrap().push((method.into(), path.into(), auth.into(), len));
                    let (status, headers, body) = match (method, path, auth) {
                        ("GET", "/", _) => ("200 OK", "Content-Type: text/html\r\n", "Fixture"),
                        ("GET", "/redirect", "unauthenticated") => ("302 Found", "Location: /must-not-follow\r\n", ""),
                        ("GET", "/redirect", _) => ("200 OK", "", ""),
                        ("GET", _, _) => ("200 OK", "Set-Cookie: fixture=1; SameSite=Lax\r\n", &*echo),
                        ("POST", "/fuzz", "admin") if body != br#"{"name":"smoke"}"# =>
                            ("500 Internal Server Error", "", &*echo),
                        ("POST", "/fuzz", "admin") => {
                            let active = traffic.duplicates_now.fetch_add(1, SeqCst) + 1;
                            traffic.duplicates_peak.fetch_max(active, SeqCst);
                            thread::sleep(Duration::from_millis(100));
                            traffic.duplicates_now.fetch_sub(1, SeqCst);
                            if traffic.regular_writes.fetch_add(1, SeqCst) == 0 {
                                ("200 OK", "", "")
                            } else {
                                ("500 Internal Server Error", "", &*echo)
                            }
                        }
                        ("POST", _, "admin") => ("200 OK", "", ""),
                        _ => ("403 Forbidden", "X-Content-Type-Options: nosniff\r\n", ""),
                    };
                    let _ = write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len());
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            traffic,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for ApiFixture {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        let _ = std::net::TcpStream::connect(self.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

#[test]
fn api_checks_rbac_headers_and_resilience_with_two_write_gates() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("api.poke.toml");
    let out = dir.path().join("out");
    let raw = "test+capability@local";
    let encoded = "test%2Bcapability%40local";
    let base64 = STANDARD.encode(raw);
    let server = ApiFixture::start(format!("SQLSTATE 42P01 {raw} {encoded} {base64}"));
    fs::write(
        &config,
        format!(
            r#"
        [api]
        check_security_headers = true
        [api.roles.admin]
        header_name = "Authorization"
        header_prefix = "Bearer "
        value_env = "POKE_REGRESSION_ADMIN"
        [api.roles.viewer]
        header_name = "Cookie"
        value = "viewer=local-fixture-viewer"
        [api.roles.operator]
        header_name = "Cookie"
        value = "operator=local-fixture-operator"
        [[api.endpoints]]
        method = "GET"
        path = "/api/{raw}/{encoded}/{base64}"
        allow_roles = ["admin"]
        deny_roles = ["viewer"]
        [[api.endpoints]]
        method = "GET"
        path = "/redirect"
        allow_roles = ["viewer"]
        [[api.endpoints]]
        method = "POST"
        path = "/fuzz"
        allow_roles = ["admin"]
        deny_roles = ["viewer", "operator"]
        safe_for_fuzz = true
        body = '{{"name":"smoke"}}'
        concurrency = 3
        [[api.endpoints]]
        method = "POST"
        path = "/untagged"
        allow_roles = ["admin"]
        body = '{{"name":"smoke"}}'
    "#
        ),
    )
    .unwrap();
    let run = |extra: &[&str]| {
        poke()
            .args(["api", "--config"])
            .arg(&config)
            .arg("--base-url")
            .arg(format!("http://{}", server.address))
            .arg("--out")
            .arg(&out)
            .args(["--annotations", "github", "--gitlab-codequality"])
            .arg(out.join("quality.json"))
            .args(extra)
            .env("POKE_REGRESSION_ADMIN", raw)
            .output()
            .unwrap()
    };
    let verify_redaction = |output: &Output| {
        let surfaces = [
            fs::read_to_string(out.join("api-report.json")).unwrap(),
            fs::read_to_string(out.join("api-report.md")).unwrap(),
            fs::read_to_string(out.join("quality.json")).unwrap(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ];
        for surface in surfaces {
            for secret in [
                raw,
                encoded,
                &base64,
                "local-fixture-viewer",
                "local-fixture-operator",
                "SQLSTATE",
            ] {
                assert!(!surface.contains(secret), "sensitive value reached output");
            }
        }
    };
    let output = run(&[]);
    status(&output, 1);
    verify_redaction(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("::error title=api_unauth_bypass::"));
    assert!(
        report(&out, "quality.json")
            .as_array()
            .is_some_and(|findings| !findings.is_empty())
    );
    let observed = report(&out, "api-report.json");
    for id in [
        "api_unauth_bypass",
        "api_rbac_escalation",
        "api_insecure_cookie",
        "api_info_leak",
        "api_missing_security_header",
    ] {
        assert!(rule(&observed, id), "{id}: {observed}");
    }
    assert!(
        observed["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["status"] == 302)
    );
    assert!(!rule(&observed, "api_malformed_5xx"));
    assert!(!rule(&observed, "api_concurrency_5xx"));
    {
        let requests = server.traffic.requests.lock().unwrap();
        assert!(
            !requests
                .iter()
                .any(|(method, path, role, _)| path == "/must-not-follow"
                    || (method == "POST"
                        && !matches!(role.as_str(), "unauthenticated" | "viewer")))
        );
        assert_eq!(
            requests
                .iter()
                .filter(|(method, _, _, _)| method == "POST")
                .count(),
            3
        );
    }
    let output = run(&["--allow-writes"]);
    status(&output, 1);
    verify_redaction(&output);
    let observed = report(&out, "api-report.json");
    for id in ["api_malformed_5xx", "api_concurrency_5xx"] {
        assert!(rule(&observed, id), "{id}: {observed}");
    }
    {
        let requests = server.traffic.requests.lock().unwrap();
        let untagged_admin = requests
            .iter()
            .filter(|(_, path, role, _)| path == "/untagged" && role == "admin")
            .count();
        assert_eq!(untagged_admin, 1);
        let fuzz = requests
            .iter()
            .filter(|(_, path, role, _)| path == "/fuzz" && role == "admin")
            .collect::<Vec<_>>();
        assert_eq!(fuzz.len(), 7);
        assert!(fuzz.iter().any(|(_, _, _, len)| *len >= 16_384));
    }
    assert!(server.traffic.duplicates_peak.load(SeqCst) >= 2);
    status(&run(&["--timeout-ms", "0"]), 2);
}

#[test]
fn recon_reads_multi_document_yaml_and_json_lists_without_secret_data() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("fixture");
    let out = dir.path().join("out");
    fs::create_dir(&fixture).unwrap();
    fs::write(
        fixture.join("manifests.yaml"),
        r#"
kind: Ingress
metadata: {namespace: edge, name: pending}
spec:
  ingressClassName: traefik
  tls: [{hosts: [example.test]}]
---
kind: IngressRoute
metadata: {namespace: edge, name: routes}
spec:
  routes:
    - match: Host("internal.test") && PathPrefix("/app")
  tls: {}
---
kind: NetworkPolicy
metadata: {namespace: edge, name: outbound}
spec:
  egress:
    - to:
        - namespaceSelector: {matchLabels: {name: destinations}}
        - ipBlock: {cidr: 192.0.2.0/24}
      ports:
        - {protocol: TCP, port: 443}
---
kind: ExternalSecret
metadata: {namespace: edge, name: material}
spec:
  secretStoreRef: {name: platform, kind: ClusterSecretStore}
  target: {name: material-target}
  data: [{remoteRef: {key: never-copy-this-remote-ref}}]
---
kind: Secret
metadata: {namespace: edge, name: never-copy-this-name}
data: {never-copy-this-key: never-copy-this-base64}
stringData: {secret: never-copy-this-secret}
"#,
    )
    .unwrap();
    fs::write(fixture.join("list.json"), r#"{"kind":"List","items":[
        {"kind":"Ingress","metadata":{"name":"active"},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.5"}]}}},
        {"kind":"IngressClass","metadata":{"name":"traefik"},"spec":{"controller":"traefik.io/ingress-controller"}},
        {"kind":"Service","metadata":{"name":"service"}},
        {"kind":"Deployment","metadata":{"name":"deployment"}}
    ]}"#).unwrap();
    let output = poke()
        .args(["recon", "--from-dir"])
        .arg(&fixture)
        .arg("--out")
        .arg(&out)
        .args(["--annotations", "github", "--gitlab-codequality"])
        .arg(out.join("quality.json"))
        .output()
        .unwrap();
    status(&output, 0);
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("::warning title=recon_empty_loadbalancer_ingress::")
    );
    assert_eq!(report(&out, "quality.json")[0]["severity"], "minor");
    let json = report(&out, "recon.json");
    assert_eq!(json["summary"]["warnings"], 1);
    assert_eq!(json["ingress_summary"]["count"], 2);
    assert_eq!(json["ingress_summary"]["tls_hosts_count"], 1);
    assert_eq!(
        json["ingress_summary"]["empty_loadbalancer_ingresses"][0]["name"],
        "edge/pending"
    );
    assert_eq!(
        json["ingress_summary"]["empty_loadbalancer_ingresses"][0]["ingress_class_name"],
        "traefik"
    );
    assert_eq!(json["crds"]["Gateway"]["installed"], false);
    assert_eq!(json["crds"]["IngressRoute"]["installed"], true);
    assert_eq!(
        json["traefik_ingressroutes"]["tls_hosts"][0],
        "internal.test"
    );
    assert_eq!(
        json["network_policies"]["by_namespace"]["edge"]["egress_ports"][0],
        "TCP/443"
    );
    assert_eq!(
        json["network_policies"]["by_namespace"]["edge"]["ip_blocks"][0]["cidr"],
        "192.0.2.0/24"
    );
    assert_eq!(
        json["external_secrets"]["items"][0]["target_secret_name"],
        "material-target"
    );
    assert_eq!(
        json["external_secrets"]["items"][0]["secret_store_ref"]["name"],
        "platform"
    );
    assert_eq!(json["secret_manifests"], 1);
    let markdown = fs::read_to_string(out.join("RECON.md")).unwrap();
    for expected in [
        "edge/pending",
        "TCP/443",
        "material-target",
        "internal.test",
    ] {
        assert!(markdown.contains(expected));
    }
    for surface in [
        json.to_string(),
        markdown,
        fs::read_to_string(out.join("quality.json")).unwrap(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ] {
        assert!(!surface.contains("never-copy-this"));
    }
}

#[test]
fn recon_live_mode_calls_only_allowlisted_list_operations() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let kubectl = dir.path().join("kubectl");
    let log = dir.path().join("kubectl.log");
    let out = dir.path().join("out");
    fs::write(&kubectl, r#"#!/bin/sh
printf '%s\n' "$*" >> "$POKE_FAKE_KUBECTL_LOG"
case "$4" in
  ingressroutes.traefik.io) printf '%s\n' "error: the server doesn't have a resource type \"ingressroutes\"" >&2; exit 1 ;;
  *) printf '{"kind":"List","items":[]}\n' ;;
esac
"#).unwrap();
    fs::set_permissions(&kubectl, fs::Permissions::from_mode(0o700)).unwrap();
    let output = poke()
        .args([
            "recon",
            "--context",
            "fixture",
            "--namespace",
            "app",
            "--out",
        ])
        .arg(&out)
        .env("PATH", dir.path())
        .env("POKE_FAKE_KUBECTL_LOG", &log)
        .output()
        .unwrap();
    status(&output, 0);
    let calls = fs::read_to_string(log).unwrap();
    let resources = calls
        .lines()
        .map(|line| {
            let args = line.split_whitespace().collect::<Vec<_>>();
            assert_eq!(
                &args[..3],
                ["--context=fixture", "--request-timeout=15s", "get"]
            );
            assert_eq!(&args[4..6], ["-o", "json"]);
            if args[3] == "ingressclasses.networking.k8s.io" {
                assert_eq!(args.len(), 6);
            } else {
                assert_eq!(args[6..], ["--namespace=app"]);
            }
            args[3]
        })
        .collect::<Vec<_>>();
    assert_eq!(
        resources,
        [
            "ingresses.networking.k8s.io",
            "ingressclasses.networking.k8s.io",
            "services",
            "networkpolicies.networking.k8s.io",
            "deployments.apps",
            "ingressroutes.traefik.io",
            "gateways.gateway.networking.k8s.io",
            "externalsecrets.external-secrets.io",
        ]
    );
    let json = report(&out, "recon.json");
    assert_eq!(json["crds"]["IngressRoute"]["installed"], false);
    assert_eq!(json["crds"]["ExternalSecret"]["installed"], true);
}

#[test]
fn contract_resolves_local_path_item_refs_and_fails_on_invalid_refs() {
    let dir = tempfile::tempdir().unwrap();
    let openapi = dir.path().join("openapi.yaml");
    let router = dir.path().join("router.go");
    let out = dir.path().join("out");
    let run = || {
        poke()
            .arg("contract")
            .arg("--openapi")
            .arg(&openapi)
            .arg("--router")
            .arg(&router)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    fs::write(
        &openapi,
        r#"
openapi: 3.1.0
paths:
  /api/orders:
    post: {responses: {201: {description: Created}}}
  /api/extra:
    $ref: '#/components/pathItems/A~1B~0%20C'
    delete: {}
components:
  pathItems:
    "A/B~ C":
      $ref: '#/components/pathItems/Final'
    Final:
      get: {}
"#,
    )
    .unwrap();
    fs::write(
        &router,
        r#"
mux.HandleFunc("POST /api/orders", h)
mux.HandleFunc("DELETE /api/extra", h)
"#,
    )
    .unwrap();
    status(&run(), 1);
    let json = report(&out, "contract-report.json");
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json["findings"][0]["rule"], "contract_router_openapi_drift");
    assert_eq!(json["findings"][0]["endpoint"], "GET /api/extra");
    fs::write(
        &router,
        r#"
mux.HandleFunc("POST /api/orders", h)
mux.HandleFunc("DELETE /api/extra", h)
mux.HandleFunc("GET /api/extra", h)
"#,
    )
    .unwrap();
    status(&run(), 0);

    fs::write(
        &openapi,
        r##"{
        "openapi":"3.0.3",
        "paths":{
            "/api/orders":{"post":{}},
            "/api/extra":{"$ref":"#/x-path-items/0","delete":{}}
        },
        "x-path-items":[{"get":{}}]
    }"##,
    )
    .unwrap();
    status(&run(), 0);

    for (reference, expected) in [
        ("#/components/pathItems/Missing", "does not resolve"),
        ("#/components/pathItems/~2bad", "does not resolve"),
        ("#/paths/~1api~1extra", "cyclic Path Item"),
    ] {
        fs::write(
            &openapi,
            format!(
                r#"
openapi: 3.1.0
paths:
  /api/extra:
    $ref: '{reference}'
"#
            ),
        )
        .unwrap();
        let result = run();
        status(&result, 2);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("contract_openapi_unresolved_ref") && stderr.contains(expected),
            "{stderr}"
        );
    }
}

#[test]
fn contract_mock_keeps_method_path_pairs_within_boolean_branches() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let mock = dir.path().join("mock.ts");
    let out = dir.path().join("out");
    fs::write(&mock, r#"
if ((method === "GET" && path === "/api/a") || (method === "POST" && path === "/api/b")) return h();
else if (method === 'patch' && (path === '/api/c' || /^\/api\/extra\/([^/]+)$/.test(path))) return h();
else if (method === 'GET' && path === '/api/has||operator') return h();
mock.get('/api/single', h);
mock.get("/api/double", h);
const routes = {"put /api/from-table": h};
"#).unwrap();
    let backend = r#"
r.Get("/api/a", h)
r.Post("/api/b", h)
r.Patch("/api/c", h)
r.Patch("/api/extra/{id}", h)
r.Get("/api/has||operator", h)
r.Get("/api/single", h)
r.Get("/api/double", h)
r.Put("/api/from-table", h)
"#;
    let run = || {
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--mock")
            .arg(&mock)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    fs::write(&router, backend).unwrap();
    status(&run(), 0);
    let json = report(&out, "contract-report.json");
    assert_eq!(json["sources"]["mock"], 8);
    assert_eq!(json["summary"]["warnings"], 0);
    fs::write(&router, backend.replace("r.Post(\"/api/b\", h)", "")).unwrap();
    status(&run(), 1);
    let json = report(&out, "contract-report.json");
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "contract_mock_orphan");
    assert_eq!(findings[0]["endpoint"], "POST /api/b");
}

#[test]
fn contract_apiref_extracts_top_level_fields_around_nested_examples() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let reference = dir.path().join("reference.tsx");
    let out = dir.path().join("out");
    fs::write(&router, r#"r.Get("/api/a", h)"#).unwrap();
    let reference_text = r#"
const docs = [
    {method: "GET", path: "/api/a"},
    {
        example: { method: 'post', path: '/api/not-a-reference', id: 123 },
        // } , method: "DELETE", path: "/api/comment"
        params: [{ label: 'a\'}' }, { label: "a\"}" }, { label: `a\`}` }],
        'method': 'get',
        /* } */ "path": '/api/orphan',
    },
];
"#;
    fs::write(&reference, reference_text).unwrap();
    let result = poke()
        .arg("contract")
        .arg("--router")
        .arg(&router)
        .arg("--api-ref")
        .arg(&reference)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    status(&result, 1);
    let json = report(&out, "contract-report.json");
    assert_eq!(json["sources"]["api_ref"], 2);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "contract_apiref_orphan");
    assert_eq!(findings[0]["endpoint"], "GET /api/orphan");
}

#[test]
fn contract_warns_when_router_is_empty_with_uimap() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let map = dir.path().join("uimap.json");
    let out = dir.path().join("out");
    fs::write(&router, "package routes\n").unwrap();
    let run = || {
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--uimap")
            .arg(&map)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    fs::write(&map, r#"{"routes":[]}"#).unwrap();
    status(&run(), 0);
    let json = report(&out, "contract-report.json");
    assert_eq!(json["summary"]["warnings"], 1);
    assert!(rule(&json, "contract_empty_source"));
    assert!(
        fs::read_to_string(out.join("contract-report.md"))
            .unwrap()
            .contains("contract_empty_source")
    );
    fs::write(&map, r#"{"routes":[{"api_calls":["GET /api/a"]}]}"#).unwrap();
    status(&run(), 1);
    let json = report(&out, "contract-report.json");
    assert!(rule(&json, "contract_empty_source"));
    assert!(rule(&json, "contract_uimap_undocumented"));
}

#[test]
fn recon_distinguishes_empty_load_balancer_entries_from_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let manifests = dir.path().join("manifests");
    let out = dir.path().join("out");
    fs::create_dir(&manifests).unwrap();
    fs::write(
        manifests.join("ingresses.yaml"),
        r#"
kind: List
items:
  - kind: Ingress
    metadata: {name: null-ingress}
    status: {loadBalancer: {ingress: null}}
  - kind: Ingress
    metadata: {name: empty-object}
    status: {loadBalancer: {ingress: [{}]}}
  - kind: Ingress
    metadata: {name: empty-values}
    status: {loadBalancer: {ingress: [{ip: "", hostname: "  "}]}}
  - kind: Ingress
    metadata: {name: valid-hostname}
    status: {loadBalancer: {ingress: [{}, {hostname: edge.test}]}}
  - kind: Ingress
    metadata: {name: valid-ip}
    status: {loadBalancer: {ingress: [{ip: 192.0.2.5}]}}
"#,
    )
    .unwrap();
    let result = poke()
        .args(["recon", "--from-dir"])
        .arg(&manifests)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    status(&result, 0);
    let json = report(&out, "recon.json");
    let empty = json["ingress_summary"]["empty_loadbalancer_ingresses"]
        .as_array()
        .unwrap();
    assert_eq!(
        empty
            .iter()
            .map(|ingress| ingress["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "default/empty-object",
            "default/empty-values",
            "default/null-ingress"
        ]
    );
}

#[test]
fn contract_config_resolves_paths_and_checks_generic_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("go")).unwrap();
    fs::write(
        root.join("go/paths.go"),
        "package routes\nconst api = \"/api/v2\"\n",
    )
    .unwrap();
    fs::write(
        root.join("go/routes.go"),
        r#"
package routes
var group string = api + "/things"
func attach(r Router) {
    r.Route(group, func(r Router) {
        r.Get("/{thing}/{view}", h)
        for _, suffix := range []string{"submit", "cancel"} {
            r.Post(fmt.Sprintf("/%s", suffix), h)
            r.Patch("/actions/" + suffix, h)
        }
    })
    sub.Get("/history", h)
    r.Mount(api + "/report", sub)
    nested.Get("/stream", h)
    sub.Mount("/events", nested)
    mux.Handle(api + "/legacy/", http.StripPrefix(api + "/legacy", legacy))
    legacy.Get("/item", h)
    add(r, api + "/helpers")
    r.Get("/livez", h)
}
func add(r Router, prefix string) {
    r.Get(prefix + "/check", h)
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("spec.yaml"),
        r#"
openapi: 3.1.0
paths:
  /api/v2/things/{thing}/summary: {get: {}}
  /api/v2/things/submit: {post: {}}
  /api/v2/things/cancel: {post: {}}
  /api/v2/things/actions/submit: {patch: {}}
  /api/v2/things/actions/cancel: {patch: {}}
  /api/v2/report/history: {get: {}}
  /api/v2/report/events/stream: {get: {}}
  /api/v2/legacy/item: {get: {}}
  /api/v2/helpers/check: {get: {}}
"#,
    )
    .unwrap();
    fs::write(
        root.join("mock.ts"),
        r#"
const API_PREFIX = "/api/v2";
const path = pathname.slice(API_PREFIX.length);
const reports = "/report";
switch (path) { case reports + "/history": return list(); }
if (path.startsWith(reports + "/events/stream")) return events();
if (pathname === API_PREFIX + "/helpers/check" && request.method === "GET") return health();
route("POST", "/things/submit", h);
handle("POST", "/things/cancel", h);
const handlers = [
    {method: "PATCH", path: "/things/actions/submit", handle: h},
    ["PATCH", "/things/actions/cancel", h],
    ["GET", API_PREFIX + "/legacy/item"],
    ["GET", "/things/42/summary"],
];
"#,
    )
    .unwrap();
    fs::write(
        root.join("reference.tsx"),
        r#"
const reference = [
    ["GET", "/api/v2/report/history", "Summary"],
    {method: "GET", path: "/api/v2/helpers/check"},
    "POST /api/v2/things/submit"
];
"#,
    )
    .unwrap();
    fs::write(
        root.join("poke.toml"),
        r#"
[contract]
router = "go"
openapi = "spec.yaml"
mock = "mock.ts"
api_ref = "reference.tsx"
openapi_scope = "partial"
api_ref_from_openapi = true
"#,
    )
    .unwrap();
    let out = root.join("out");
    let run = |extra: &[&str]| {
        poke()
            .arg("contract")
            .arg("--config")
            .arg(root.join("poke.toml"))
            .arg("--out")
            .arg(&out)
            .args(extra)
            .output()
            .unwrap()
    };
    status(&run(&[]), 0);
    let value = report(&out, "contract-report.json");
    assert_eq!(value["metadata"]["openapi_scope"], "partial");
    assert_eq!(
        value["sources"],
        serde_json::json!({"router":9,"openapi":9,"mock":9,"api_ref":9})
    );
    let router_file = root.join("go/routes.go");
    status(&run(&["--router", router_file.to_str().unwrap()]), 0);
    assert_eq!(report(&out, "contract-report.json")["sources"]["router"], 9);
    status(&run(&["--api-ref-from-openapi=false"]), 0);
    assert_eq!(
        report(&out, "contract-report.json")["sources"]["api_ref"],
        3
    );
    status(
        &run(&["--openapi-scope", "full", "--ignore-prefix", "/skip"]),
        1,
    );
    let value = report(&out, "contract-report.json");
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "contract_router_openapi_drift"
                && finding["endpoint"] == "GET /livez")
    );
    fs::write(
        root.join("missing.yaml"),
        "openapi: 3.1.0\npaths:\n  /api/v2/report/other: {get: {}}\n",
    )
    .unwrap();
    let override_spec = root.join("missing.yaml");
    status(&run(&["--openapi", override_spec.to_str().unwrap()]), 1);
    assert!(
        report(&out, "contract-report.json")["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule"] == "contract_router_openapi_drift"
                && finding["endpoint"] == "GET /api/v2/report/other")
    );
}

#[test]
fn contract_waivers_validate_expiry_and_filter_ci() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("router.go"), r#"r.Get("/api/test", h)"#).unwrap();
    fs::write(
        root.join("usage.ts"),
        r#"const routes = ["GET /api/fake%", "GET /api/secret-phrase"];"#,
    )
    .unwrap();
    let config = root.join("poke.toml");
    let base = r#"
[contract]
router = "router.go"
api_ref = "usage.ts"
[setup.local_storage]
session = "secret-phrase"
"#;
    let out = root.join("out");
    let quality = root.join("quality.json");
    let run = || {
        poke()
            .arg("contract")
            .arg("--config")
            .arg(&config)
            .arg("--out")
            .arg(&out)
            .args(["--annotations", "github", "--gitlab-codequality"])
            .arg(&quality)
            .output()
            .unwrap()
    };
    let waiver = r#"
[[ignore]]
rule = "contract_apiref_orphan"
route = "/api/secret-phrase"
match = "ABSENT FROM BACKEND"
reason = " Review #1 "
expires = "2099-12-31"
"#;
    fs::write(&config, format!("{base}{waiver}")).unwrap();
    let output = run();
    status(&output, 1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("::error title=contract_apiref_orphan::GET /api/fake%25"));
    assert!(stdout.contains("::warning title=contract_apiref_missing::"));
    assert!(!stdout.contains("secret-phrase"));
    let value = report(&out, "contract-report.json");
    assert_eq!(
        value["summary"],
        serde_json::json!({"errors":1,"warnings":1,"suppressed":1})
    );
    assert_eq!(value["suppressed"][0]["reason"], "Review #1");
    assert_eq!(value["suppressed"][0]["endpoint"], "GET /api/[REDACTED]");
    let quality_json = report(root, "quality.json");
    assert_eq!(quality_json.as_array().unwrap().len(), 2);
    assert_eq!(quality_json[0]["location"]["path"], "poke.toml");
    assert_eq!(quality_json[0]["location"]["lines"]["begin"], 1);
    assert_eq!(quality_json[0]["severity"], "major");
    assert_eq!(quality_json[1]["severity"], "minor");
    let fingerprint = quality_json[0]["fingerprint"].as_str().unwrap();
    assert!(fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()));
    status(&run(), 1);
    assert_eq!(quality_json, report(root, "quality.json"));

    // Relative spellings must produce byte-for-byte identical Code Quality reports.
    fs::create_dir(root.join("sub")).unwrap();
    for config_path in ["poke.toml", "./poke.toml", "sub/../poke.toml"] {
        status(
            &poke()
                .current_dir(root)
                .args([
                    "contract",
                    "--config",
                    config_path,
                    "--out",
                    "out",
                    "--gitlab-codequality",
                    "quality.json",
                ])
                .output()
                .unwrap(),
            1,
        );
        assert_eq!(quality_json, report(root, "quality.json"));
    }

    fs::write(
        &config,
        format!("{base}{}", waiver.replace("2099-12-31", "2000-01-01")),
    )
    .unwrap();
    let output = run();
    status(&output, 1);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("secret-phrase"));
    let value = report(&out, "contract-report.json");
    assert_eq!(value["summary"]["suppressed"], 0);
    assert_eq!(value["summary"]["errors"], 3);
    assert_eq!(value["findings"][3]["rule"], "ignore_expired");

    for invalid in [
        waiver.replace("contract_apiref_orphan", " "),
        waiver.replace(" Review #1 ", " "),
        waiver.replace("2099-12-31", "2026-02-29"),
    ] {
        fs::write(&config, format!("{base}{invalid}")).unwrap();
        status(&run(), 2);
    }
}

#[test]
fn doctor_selects_chromium_by_cli_env_then_autodiscovery() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let [explicit, poke_chrome, chrome_bin, legacy, fallback, missing] = [
        "explicit chrome",
        "poke chrome",
        "chrome bin",
        "legacy chrome",
        "chromium",
        "missing chrome",
    ]
    .map(|name| dir.path().join(name));
    for path in [&explicit, &poke_chrome, &chrome_bin, &legacy, &fallback] {
        fs::write(path, "#!/bin/sh\nprintf 'Chromium 151.0.7922.34\\n'\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |cli: Option<&Path>, paths: [Option<&Path>; 3]| {
        let mut command = poke();
        command.args(["doctor", "--json"]).env("PATH", dir.path());
        command.env("POKE_HELM", &missing);
        for (name, path) in ["POKE_CHROME", "CHROME_BIN", "CHROME"]
            .into_iter()
            .zip(paths)
        {
            command.env_remove(name);
            if let Some(path) = path {
                command.env(name, path);
            }
        }
        if let Some(path) = cli {
            command.arg("--chrome").arg(path);
        }
        let output = command.output().unwrap();
        let doctor: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output, doctor["chrome"].clone())
    };
    let empty = Path::new("");
    for (cli, paths, expected) in [
        (Some(explicit.as_path()), [None, None, None], &explicit),
        (
            None,
            [Some(poke_chrome.as_path()), None, None],
            &poke_chrome,
        ),
        (None, [None, Some(chrome_bin.as_path()), None], &chrome_bin),
        (None, [None, None, Some(legacy.as_path())], &legacy),
        (
            Some(&explicit),
            [Some(&poke_chrome), Some(&chrome_bin), Some(&legacy)],
            &explicit,
        ),
        (
            None,
            [Some(&poke_chrome), Some(&chrome_bin), Some(&legacy)],
            &poke_chrome,
        ),
        (
            None,
            [Some(empty), Some(&chrome_bin), Some(&legacy)],
            &chrome_bin,
        ),
        (None, [Some(empty), Some(empty), Some(&legacy)], &legacy),
    ] {
        let (output, chrome) = run(cli, paths);
        status(&output, 0);
        assert_eq!(chrome["path"], json!(expected.canonicalize().unwrap()));
    }

    let (output, auto) = run(None, [None; 3]);
    let (empty_output, empty_auto) = run(None, [Some(empty); 3]);
    assert!(Path::new(auto["path"].as_str().unwrap()).is_file());
    assert_eq!(empty_output.status, output.status);
    assert_eq!(empty_auto, auto);

    for (cli, paths) in [
        (
            Some(missing.as_path()),
            [
                Some(poke_chrome.as_path()),
                Some(chrome_bin.as_path()),
                Some(legacy.as_path()),
            ],
        ),
        (
            None,
            [Some(missing.as_path()), Some(&chrome_bin), Some(&legacy)],
        ),
        (None, [Some(empty), Some(&missing), Some(&legacy)]),
        (None, [Some(empty), Some(empty), Some(&missing)]),
    ] {
        let (output, chrome) = run(cli, paths);
        status(&output, 1);
        assert_eq!(chrome["status"], "error");
        assert!(
            chrome["detail"]
                .as_str()
                .unwrap()
                .contains(missing.to_str().unwrap())
        );
    }
}

#[test]
fn doctor_checks_contract_paths_and_treats_missing_kubectl_as_warning() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let chrome = dir.path().join("chrome");
    fs::write(
        &chrome,
        "#!/bin/sh\n[ \"$1\" = --version ] || exit 1\nprintf 'Chromium 151.0.7922.34\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&chrome, fs::Permissions::from_mode(0o755)).unwrap();
    let spec = dir.path().join("spec.yaml");
    fs::write(&spec, "openapi: 3.1.0\npaths: {}\n").unwrap();
    let config = dir.path().join("poke.toml");
    fs::write(&config, "[contract]\nopenapi = 'spec.yaml'\n").unwrap();
    let run = |browser: &std::path::Path| {
        poke()
            .args(["doctor", "--json", "--chrome"])
            .arg(browser)
            .arg("--config")
            .arg(&config)
            .env("PATH", dir.path())
            .output()
            .unwrap()
    };
    let output = run(&chrome);
    status(&output, 0);
    let doctor: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doctor["kubectl"]["status"], "warning");
    assert_eq!(doctor["chrome"]["version"], "Chromium 151.0.7922.34");
    assert_eq!(doctor["config"]["status"], "ok");
    let other_tool = dir.path().join("other-tool");
    fs::write(&other_tool, "#!/bin/sh\nprintf 'git version 2.50.0\\n'\n").unwrap();
    fs::set_permissions(&other_tool, fs::Permissions::from_mode(0o755)).unwrap();
    status(&run(&other_tool), 1);
    fs::write(&config, "").unwrap();
    status(&run(&chrome), 1);
    fs::write(&config, "[api]\nendpoints='oops'").unwrap();
    status(&run(&chrome), 1);
    let valid_api = r#"
[api]
base_url = "https://example.test"
[api.roles.service]
header_name = "Authorization"
header_prefix = "Bearer "
value_env = "POKE_DOCTOR_TEST_UNSET_TOKEN"
[[api.endpoints]]
method = "GET"
path = "/private"
deny_roles = ["service"]
"#;
    fs::write(&config, valid_api).unwrap();
    status(&run(&chrome), 0);
    for invalid in [
        valid_api.replace("/private", "//outside"),
        valid_api.replace(r#"["service"]"#, r#"["missing"]"#),
        valid_api.replace("Authorization", "Host"),
    ] {
        fs::write(&config, invalid).unwrap();
        status(&run(&chrome), 1);
    }
    fs::write(&config, "[contract]\nopenapi = 'spec.yaml'\n").unwrap();
    let docs = include_str!("../docs/CONTRACT.md");
    let schema = docs
        .split_once("## 3. ")
        .unwrap()
        .1
        .split_once("```toml\n")
        .unwrap()
        .1
        .split_once("```")
        .unwrap()
        .0;
    fs::write(&config, schema).unwrap();
    status(&run(&chrome), 0);
    fs::write(&config, "[contract]\nopenapi = 'spec.yaml'\n").unwrap();
    let missing = run(&dir.path().join("no-chrome"));
    status(&missing, 1);
    let doctor: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(doctor["chrome"]["status"], "error");
    fs::remove_file(spec).unwrap();
    let missing = run(&chrome);
    status(&missing, 1);
    let doctor: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(doctor["config"]["status"], "error");
}

#[test]
fn contract_strip_prefix_reconstructs_and_filters_external_paths() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let spec = dir.path().join("spec.yaml");
    fs::write(
        &router,
        r#"
package main
import "net/http"
func main() {
    r := http.NewServeMux()
    sub := http.NewServeMux()
    sub.HandleFunc("GET /v8/t", func(w http.ResponseWriter, _ *http.Request) {
        w.WriteHeader(204)
    })
    r.Handle("/api/v8/", http.StripPrefix("/api", sub))
}
"#,
    )
    .unwrap();
    let contract = |path| {
        fs::write(
            &spec,
            format!("openapi: 3.1.0\npaths:\n  {path}: {{get: {{}}}}\n"),
        )
        .unwrap();
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--openapi")
            .arg(&spec)
            .arg("--out")
            .arg(dir.path())
            .output()
            .unwrap()
    };
    status(&contract("/api/v8/t"), 0);
    let value = report(dir.path(), "contract-report.json");
    assert_eq!(value["sources"]["router"], 1);
    assert_eq!(value["summary"]["errors"], 0);
    status(&contract("/api/v8/v8/t"), 1);
    let value = report(dir.path(), "contract-report.json");
    assert_eq!(value["summary"]["errors"], 2);
    assert!(rule(&value, "contract_router_openapi_drift"));

    let source = fs::read_to_string(&router).unwrap().replace(
        r#"    r.Handle("/api/v8/", "#,
        "    sub.HandleFunc(\"GET /v9/t\", handle)\n    r.Handle(\"/api/v8/\", ",
    );
    fs::write(&router, source).unwrap();
    status(&contract("/api/v8/t"), 0);
    assert_eq!(
        report(dir.path(), "contract-report.json")["sources"]["router"],
        1
    );
    status(&contract("/api/v9/t"), 1);
}

#[test]
fn contract_mounts_loop_routes_and_omits_factory_roots() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let factory = dir.path().join("factory.go");
    let spec = dir.path().join("spec.yaml");
    fs::write(
        &router,
        r#"
package main
func register(r Router) {
    sub := NewRouter()
    r.Mount("/api/v8", sub)
    for _, x := range []string{"red", "blue"} {
        sub.Get("/" + x, handle)
    }
    sub.Route("/group", func(sub Router) {
        sub.Get("/t", handle)
    })
    r.Mount("/api/v8/factory", newMux())
    r.Mount("/api/v9/factory", newMux())
}
"#,
    )
    .unwrap();
    fs::write(
        &factory,
        r#"
package main
func newMux() Router {
    c := NewRouter()
    c.Get("/t", handle)
    return c
}
"#,
    )
    .unwrap();
    fs::write(
        &spec,
        r#"
openapi: 3.1.0
paths:
  /api/v8/red: {get: {}}
  /api/v8/blue: {get: {}}
  /api/v8/group/t: {get: {}}
  /api/v8/factory/t: {get: {}}
  /api/v9/factory/t: {get: {}}
"#,
    )
    .unwrap();
    for input in [&router, &dir.path().to_path_buf()] {
        status(
            &poke()
                .arg("contract")
                .arg("--router")
                .arg(input)
                .arg("--openapi")
                .arg(&spec)
                .arg("--out")
                .arg(dir.path())
                .output()
                .unwrap(),
            0,
        );
        let value = report(dir.path(), "contract-report.json");
        assert_eq!(value["sources"]["router"], 5);
        assert_eq!(value["summary"]["errors"], 0);
    }
}

#[test]
fn generated_api_reference_accepts_covered_go_pattern() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("router.go");
    let spec = dir.path().join("spec.yaml");
    fs::write(&router, r#"r.Get("/api/{one}/{two}", handle)"#).unwrap();
    fs::write(
        &spec,
        "openapi: 3.1.0\npaths:\n  /api/{id}/workloads: {get: {}}\n",
    )
    .unwrap();
    let run = |extra: &[&str]| {
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--openapi")
            .arg(&spec)
            .arg("--api-ref-from-openapi")
            .args(extra)
            .arg("--out")
            .arg(dir.path())
            .output()
            .unwrap()
    };
    status(&run(&[]), 0);
    let value = report(dir.path(), "contract-report.json");
    assert_eq!(value["summary"]["warnings"], 0);
    assert_eq!(value["findings"], serde_json::json!([]));
    fs::write(
        &router,
        r#"
r.Get("/api/{one}/{two}", handle)
r.Post("/api/{one}/{two}", handle)
"#,
    )
    .unwrap();
    status(&run(&["--openapi-scope", "partial"]), 0);
    let value = report(dir.path(), "contract-report.json");
    assert_eq!(value["summary"]["warnings"], 1);
    assert_eq!(value["findings"][0]["endpoint"], "POST /api/:param/:param");
    assert_eq!(value["findings"][0]["rule"], "contract_apiref_missing");
}

#[test]
fn api_masks_composite_role_secrets_in_reports_and_ci() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("api.toml");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut received = Vec::new();
        for stream in listener.incoming().take(15) {
            let mut stream = stream.unwrap();
            let headers = BufReader::new(&mut stream)
                .lines()
                .map_while(Result::ok)
                .take_while(|line| !line.is_empty())
                .collect::<Vec<_>>();
            received.extend(headers);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
        received
    });
    let marker_paths = [
        "/api/mirror/r2bearer+/=/r2cookie+/=/r1prefs/r1basic/r1pair1+words%21/r1pair2/keep%2f+ok",
        "/api/mirror/r2bearer+%2F=/r2cookie+%2F=/r1prefs/r1basic/r1pair1%20words!/r1pair2/keep%2f+ok",
        "/api/mirror/r2bearer%2b%2F%3D/r2cookie%2B%2f%3d/r1prefs/r1basic/r1pair1+words%21/r1pair2/keep%2f+ok",
    ];
    let endpoints = marker_paths
        .iter()
        .map(|path| {
            format!(
                r#"
[[api.endpoints]]
method = "GET"
path = "{path}"
deny_roles = ["bearer", "cookies", "prefix", "pairs"]
"#
            )
        })
        .collect::<String>();
    fs::write(
        &config,
        format!(
            r#"
[api]
base_url = "http://{address}"
[api.roles.bearer]
header_name = "Authorization"
value = "Bearer r2bearer+/="
[api.roles.cookies]
header_name = "Cookie"
value = 'sid=r2cookie+/=; prefs="r1prefs"'
[api.roles.prefix]
header_name = "X-Credentials"
value = "bAsIc  r1basic"
[api.roles.pairs]
header_name = "X-Credentials"
value = "a=r1pair1 words!; b=r1pair2"
{endpoints}
"#
        ),
    )
    .unwrap();
    let output = poke()
        .arg("api")
        .arg("--config")
        .arg(&config)
        .arg("--out")
        .arg(dir.path())
        .args(["--annotations", "github", "--gitlab-codequality"])
        .arg(dir.path().join("gl.json"))
        .output()
        .unwrap();
    status(&output, 1);
    let reports = report(dir.path(), "api-report.json");
    assert_eq!(reports["summary"]["errors"], 15);
    assert_eq!(reports["checks"].as_array().unwrap().len(), 15);
    for finding in reports["findings"].as_array().unwrap() {
        assert_eq!(
            finding["endpoint"],
            "GET /api/mirror/[REDACTED]/[REDACTED]/[REDACTED]/[REDACTED]/[REDACTED]/[REDACTED]/keep%2f+ok"
        );
    }
    let quality = report(dir.path(), "gl.json");
    assert_eq!(quality.as_array().unwrap().len(), 15);
    let received = server.join().unwrap();
    for path in marker_paths {
        let line = format!("GET {path} HTTP/1.1");
        assert_eq!(
            received.iter().filter(|request| *request == &line).count(),
            5
        );
    }
    assert!(
        received
            .iter()
            .any(|header| header.eq_ignore_ascii_case("authorization: Bearer r2bearer+/="))
    );
    assert!(
        received
            .iter()
            .any(|header| header.eq_ignore_ascii_case("cookie: sid=r2cookie+/=; prefs=\"r1prefs\""))
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout)
            .matches("::error ")
            .count(),
        15
    );
    let markers = [
        "r2bearer", "r2cookie", "r1prefs", "r1basic", "r1pair1", "r1pair2",
    ];
    for text in [
        String::from_utf8(output.stdout).unwrap(),
        fs::read_to_string(dir.path().join("api-report.json")).unwrap(),
        fs::read_to_string(dir.path().join("api-report.md")).unwrap(),
        fs::read_to_string(dir.path().join("gl.json")).unwrap(),
    ] {
        assert!(text.contains("[REDACTED]"));
        for marker in markers {
            assert!(!text.contains(marker), "credential reached output");
        }
    }
}

#[test]
fn contract_intersects_serve_mux_methods_and_specializes_inner_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("routes.go");
    let spec = dir.path().join("spec.yaml");
    let run = |paths: &str| {
        fs::write(&spec, format!("openapi: 3.1.0\npaths:\n{paths}")).unwrap();
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--openapi")
            .arg(&spec)
            .arg("--out")
            .arg(dir.path())
            .output()
            .unwrap()
    };
    for (outer, inner) in [
        ("GET /api/v8/", "GET /v8/t"),
        ("GET /api/v8/", "/v8/t"),
        ("/api/v8/", "GET /v8/t"),
        ("GET /api/v8/", "GET /{version}/t"),
    ] {
        fs::write(
            &router,
            format!(
                r#"
func routes(r Router) {{
    sub := http.NewServeMux()
    sub.HandleFunc("{inner}", handle)
    r.Handle("{outer}", http.StripPrefix("/api", sub))
}}
"#
            ),
        )
        .unwrap();
        status(&run("  /api/v8/t: {get: {}}\n"), 0);
        let value = report(dir.path(), "contract-report.json");
        assert_eq!(value["sources"]["router"], 1);
        assert_eq!(value["summary"]["errors"], 0);
        status(&run("  /api/v9/t: {get: {}}\n"), 1);
        status(&run("  /api/v8/t: {post: {}}\n"), 1);
    }
    fs::write(
        &router,
        r#"
sub.HandleFunc("POST /v8/t", handle)
r.Handle("GET /api/v8/", http.StripPrefix("/api", sub))
"#,
    )
    .unwrap();
    status(&run("  /api/v8/t: {get: {}, post: {}}\n"), 1);
    let value = report(dir.path(), "contract-report.json");
    assert_eq!(value["sources"]["router"], 0);
    assert_eq!(value["summary"]["errors"], 2);
}

#[test]
fn contract_mounts_local_factory_bindings_without_inventing_root_routes() {
    let dir = tempfile::tempdir().unwrap();
    let router = dir.path().join("routes.go");
    let spec = dir.path().join("spec.yaml");
    fs::write(
        &router,
        r#"
func register(r Router) {
    s := newMux("/v8/t")
    r.Handle("GET /api/v8/", http.StripPrefix("/api", s))
    child := newMux("/t")
    r.Mount("/other", child)
    {
        child := newMux("/new")
        r.Mount("/scope", child)
    }
    r.Mount("/again", child)
    child = newMux("/updated")
    r.Mount("/later", child)
}
func newMux(path string) Router {
    sub := NewRouter()
    sub.Get(path, handle)
    return sub
}
"#,
    )
    .unwrap();
    let run = |paths: &str| {
        fs::write(&spec, format!("openapi: 3.1.0\npaths:\n{paths}")).unwrap();
        poke()
            .arg("contract")
            .arg("--router")
            .arg(&router)
            .arg("--openapi")
            .arg(&spec)
            .arg("--out")
            .arg(dir.path())
            .output()
            .unwrap()
    };
    status(
        &run(r#"
  /api/v8/t: {get: {}}
  /other/t: {get: {}}
  /scope/new: {get: {}}
  /again/t: {get: {}}
  /later/updated: {get: {}}
"#),
        0,
    );
    assert_eq!(
        report(dir.path(), "contract-report.json")["sources"]["router"],
        5
    );
    status(&run("  /api/v8/: {get: {}}\n  /v8/t: {get: {}}\n"), 1);
}

#[test]
fn recon_chart_mock_checks_arguments_validation_and_safe_failure() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let chart = root.join("chart");
    let values = root.join("input.yaml");
    let helm = root.join("mock-helm");
    let out = root.join("out");
    fs::create_dir(&chart).unwrap();
    fs::write(
        chart.join("Chart.yaml"),
        "apiVersion: v2\nname: sample\nversion: 0.1.0\n",
    )
    .unwrap();
    fs::write(&values, "{}").unwrap();
    fs::write(
        &helm,
        r#"#!/bin/sh
if [ "$1" = version ] && [ "$2" = --short ]; then
  printf 'v4.0.0\n'
  exit
fi
[ "$#" = 11 ] && [ "$1" = template ] && [ "$2" = poke-recon ] &&
  [ "$3" = "$CHART" ] && [ "$4" = --namespace ] && [ "$5" = test ] &&
  [ "$6" = -f ] && [ "$7" = "$VALUES" ] && [ "$8" = --set ] &&
  [ "$9" = 'first=mock-sensitive-marker' ] && [ "${10}" = --set ] &&
  [ "${11}" = 'second=mock-other-marker' ] || exit 99
if [ "${FAIL:-0}" = 1 ]; then
  printf 'failed: %s %s\n' "$9" "${11}" >&2
  printf 'rendered mock-sensitive-marker\n'
  exit 3
fi
printf 'kind: Deployment\n---\nkind: Secret\nstringData: {x: mock-sensitive-marker}\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&helm, fs::Permissions::from_mode(0o755)).unwrap();
    let command = || {
        let mut cmd = poke();
        cmd.env("POKE_HELM", &helm)
            .env("CHART", &chart)
            .env("VALUES", &values);
        cmd
    };
    let run = |fail: &str| {
        command()
            .args(["recon", "--chart"])
            .arg(&chart)
            .args(["--namespace", "test", "--values"])
            .arg(&values)
            .args([
                "--set",
                "first=mock-sensitive-marker",
                "--set",
                "second=mock-other-marker",
                "--out",
            ])
            .arg(&out)
            .env("FAIL", fail)
            .output()
            .unwrap()
    };
    status(&run("0"), 0);
    let json = report(&out, "recon.json");
    assert_eq!(json["source"], "helm-chart");
    assert_eq!(json["chart"], chart.to_str().unwrap());
    assert_eq!(json["values"][0], values.to_str().unwrap());
    assert_eq!(json["release_name"], "poke-recon");
    assert_eq!(json["deployments"], 1);
    assert_eq!(json["secret_manifests"], 1);
    let failed = run("1");
    status(&failed, 2);
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stderr),
        String::from_utf8_lossy(&failed.stdout)
    );
    assert!(
        diagnostic.contains("helm template failed") && diagnostic.contains("3"),
        "{diagnostic}"
    );
    assert!(
        !diagnostic.contains("mock-sensitive-marker") && !diagnostic.contains("mock-other-marker"),
        "{diagnostic}"
    );

    let doctor = command().args(["doctor", "--json"]).output().unwrap();
    let doctor: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor["helm"]["version"], "v4.0.0");

    for args in [
        vec!["--chart", "missing"],
        vec!["--chart", "chart", "-f", "missing"],
        vec!["--chart", "chart", "--set", "missing-equals"],
        vec!["--chart", "chart", "--from-dir", "chart"],
        vec!["--chart", "chart", "--context", "test"],
        vec!["--from-dir", "chart", "--namespace", "test"],
        vec!["--from-dir", "chart", "--release-name", "named"],
        vec!["--from-dir", "chart", "--set", "one=value"],
        vec!["--from-dir", "chart", "-f", "input.yaml"],
        vec![],
    ] {
        status(
            &command()
                .current_dir(root)
                .arg("recon")
                .args(args)
                .arg("--out")
                .arg(&out)
                .output()
                .unwrap(),
            2,
        );
    }

    fs::write(
        chart.join("t.yaml"),
        "{{- if .Values.enabled }}\nkind: Deployment\n{{- end }}",
    )
    .unwrap();
    let from_dir = || {
        command()
            .args(["recon", "--from-dir"])
            .arg(&chart)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap()
    };
    let unrendered = from_dir();
    status(&unrendered, 2);
    assert!(String::from_utf8_lossy(&unrendered.stderr).contains("Use poke recon --chart <dir>"));

    fs::remove_file(chart.join("t.yaml")).unwrap();
    fs::create_dir(chart.join("templates")).unwrap();
    let quoted = chart.join("templates/service.yaml");
    fs::write(
        &quoted,
        r#"kind: Service
metadata: {name: "{{ .Values.name }}"}"#,
    )
    .unwrap();
    let unrendered = from_dir();
    status(&unrendered, 2);
    assert!(String::from_utf8_lossy(&unrendered.stderr).contains("Use poke recon --chart <dir>"));
    fs::write(&quoted, "kind: Service\nmetadata: {name: rendered}").unwrap();
    status(&from_dir(), 0);
    assert_eq!(report(&out, "recon.json")["services"], 1);
}

#[test]
fn recon_chart_renders_with_real_helm_and_skips_secret_fields() {
    let homebrew = Path::new("/opt/homebrew/bin/helm");
    let helm = if homebrew.is_file() {
        homebrew
    } else {
        Path::new("helm")
    };
    match Command::new(helm).args(["version", "--short"]).output() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        result => status(&result.unwrap(), 0),
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let chart = root.join("chart");
    let out = root.join("out");
    fs::create_dir_all(chart.join("templates")).unwrap();
    fs::write(
        chart.join("Chart.yaml"),
        "apiVersion: v2\nname: sample\nversion: 0.1.0\n",
    )
    .unwrap();
    fs::write(root.join("base.yaml"), "class: base-class\n").unwrap();
    fs::write(root.join("override.yaml"), "class: status\n").unwrap();
    fs::write(
        chart.join("templates/workload.yaml"),
        r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
  annotations: {example.org/test: annotation-only-marker}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ .Release.Name }}-{{ .Values.label }}
  namespace: {{ .Release.Namespace }}
spec:
  ingressClassName: {{ .Values.class }}
  tls:
    - hosts: [sample.example]
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: status}
spec:
  controller: example.org/{{ .Values.key }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: workload
  namespace: {{ .Release.Namespace }}
spec:
  egress:
    - ports: [{port: 443}, {port: {{ .Values.label }}}]
---
apiVersion: v1
kind: Secret
metadata:
  name: secret-name-marker
data:
  blob: ZGF0YS1tYXJrZXI=
stringData:
  key: {{ .Values.testKey | quote }}
"#,
    )
    .unwrap();
    let output = poke()
        .env("POKE_HELM", helm)
        .current_dir(root)
        .args([
            "recon",
            "--chart",
            "chart",
            "--release-name",
            "sample-release",
            "--namespace",
            "sample-space",
            "-f",
            "base.yaml",
            "-f",
            "override.yaml",
            "--set",
            "label=override-name-marker,testKey=local-only-marker",
            "--set",
            "key=SENSITIVE_SECRET_VALUE,schema=ip_blocks",
            "--out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    status(&output, 0);
    let json = report(&out, "recon.json");
    assert_eq!(
        json["values"],
        serde_json::json!(["base.yaml", "override.yaml"])
    );
    assert_eq!(json["deployments"], 1);
    assert_eq!(json["ingress_summary"]["classes_used"]["status"], 1);
    assert_eq!(
        json["ingress_summary"]["empty_loadbalancer_ingresses"][0]["name"],
        "sample-space/sample-release-[REDACTED]"
    );
    assert_eq!(
        json["network_policies"]["by_namespace"]["sample-space"]["egress_ports"][0],
        "TCP/443"
    );
    assert_eq!(json["secret_manifests"], 1);
    assert_eq!(json["ingress_classes"]["status"], "example.org/[REDACTED]");
    assert!(json["crds"]["Ingress"]["installed"].as_bool().unwrap());
    assert_eq!(
        json["network_policies"]["by_namespace"]["sample-space"]["egress_ports"][1],
        "TCP/[REDACTED]"
    );
    let files: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(files.iter().any(|name| name == "RECON.md"), "{files:?}");
    let md = fs::read_to_string(out.join("RECON.md")).unwrap();
    assert!(
        md.contains("status: 1 ingress(es), controller example.org/[REDACTED]"),
        "{md}"
    );
    for metadata in ["helm-chart", "sample-release", "override.yaml"] {
        assert!(md.contains(metadata), "{md}");
    }
    for artifact in [json.to_string(), md] {
        for marker in [
            "annotation-only-marker",
            "SENSITIVE_SECRET_VALUE",
            "secret-name-marker",
            "ZGF0YS1tYXJrZXI=",
            "local-only-marker",
            "override-name-marker",
            "stringData",
        ] {
            assert!(
                !artifact.contains(marker),
                "unexpected field or value {marker}"
            );
        }
    }
}

#[test]
fn contract_routes_json_accepts_three_shapes_and_merges_sources() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let out = root.join("out");
    let routes = root.join("routes.json");
    let command = || {
        let mut cmd = poke();
        cmd.current_dir(root)
            .args([
                "contract",
                "--routes-json",
                "routes.json",
                "--ignore-prefix",
                "/skip",
                "--out",
            ])
            .arg(&out);
        cmd
    };
    let ui = root.join("map.json");
    fs::write(
        &ui,
        r#"{"routes":[{"api_calls":["GET /api/items/:id","POST /api/items"]}]}"#,
    )
    .unwrap();
    for input in [
        r#"["GET /api/items/{id}/","POST /api/items","GET /skip/x"]"#,
        r#"[{"method":"get","path":"/api/items/{id}"},{"method":"POST","path":"/api/items"},{"method":"GET","path":"/skip"}]"#,
        r#"{"routes":["GET /api/items/{id}",{"method":"POST","path":"/api/items"},"GET /skip/x"]}"#,
    ] {
        fs::write(&routes, input).unwrap();
        status(&command().output().unwrap(), 0);
        status(&command().arg("--uimap").arg(&ui).output().unwrap(), 0);
        assert_eq!(
            report(&out, "contract-report.json")["sources"]["routes_json"],
            2
        );
    }

    fs::write(&routes, r#"["GET /api/items/{id}"]"#).unwrap();
    fs::write(
        root.join("router.go"),
        r#"package sample
func register(r Router) { r.Post("/api/items", handler) }"#,
    )
    .unwrap();
    status(&command().arg("--uimap").arg(&ui).output().unwrap(), 1);
    status(
        &command()
            .args(["--router", "router.go", "--uimap"])
            .arg(&ui)
            .output()
            .unwrap(),
        0,
    );
    let json = report(&out, "contract-report.json");
    assert_eq!(json["sources"]["routes_json"], 1);
    assert_eq!(json["sources"]["router"], 1);

    for input in [
        "[",
        "{}",
        r#"{"routes":{}}"#,
        "[null]",
        r#"["FAKE /ok"]"#,
        r#"["GET relative"]"#,
        r#"["/api/no-method"]"#,
        r#"[{"method":true,"path":"/"}]"#,
    ] {
        fs::write(&routes, input).unwrap();
        let rejected = command().output().unwrap();
        status(&rejected, 2);
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("--routes-json"),
            "{rejected:?}"
        );
    }
}

#[test]
fn contract_parameterized_implementation_covers_only_compatible_uimap_calls() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let out = root.join("out");
    let uimap = root.join("uimap.json");
    fs::write(root.join("routes.json"), r#"["GET /api/items/{id}"]"#).unwrap();
    fs::write(
        root.join("router.go"),
        r#"package sample
func register(r Router) { r.Get("/api/items/{id}", handler) }"#,
    )
    .unwrap();
    for sources in [
        &["--router", "router.go"][..],
        &["--routes-json", "routes.json"],
        &["--router", "router.go", "--routes-json", "routes.json"],
    ] {
        let run = |calls: &[&str]| {
            fs::write(&uimap, json!({"routes":[{"api_calls":calls}]}).to_string()).unwrap();
            poke()
                .current_dir(root)
                .args(["contract", "--uimap", "uimap.json", "--out"])
                .arg(&out)
                .args(sources)
                .output()
                .unwrap()
        };
        status(&run(&["GET /api/items/blue"]), 0);
        status(
            &run(&[
                "GET /api/items/blue",
                "POST /api/items/blue",
                "GET /api/items/blue/details",
            ]),
            1,
        );
        let result = report(&out, "contract-report.json");
        let unmatched: Vec<_> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                assert_eq!(finding["rule"], "contract_uimap_undocumented");
                finding["endpoint"].as_str().unwrap()
            })
            .collect();
        assert_eq!(
            unmatched,
            ["GET /api/items/blue/details", "POST /api/items/blue"]
        );
    }
}

#[test]
fn contract_openapi_reference_covers_parameterized_implementation_symmetrically() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let out = root.join("out");
    fs::write(root.join("routes.json"), r#"["GET /api/items/{id}"]"#).unwrap();
    fs::write(
        root.join("router.go"),
        r#"package sample
func register(r Router) { r.Get("/api/items/{id}", handler) }"#,
    )
    .unwrap();
    fs::write(
        root.join("openapi.yaml"),
        "openapi: 3.1.0\npaths:\n  /api/items/blue: {get: {}}\n",
    )
    .unwrap();
    for sources in [
        &["--router", "router.go"][..],
        &["--routes-json", "routes.json"],
        &["--router", "router.go", "--routes-json", "routes.json"],
    ] {
        let output = poke()
            .current_dir(root)
            .args([
                "contract",
                "--openapi",
                "openapi.yaml",
                "--api-ref-from-openapi",
                "--out",
            ])
            .arg(&out)
            .args(sources)
            .output()
            .unwrap();
        status(&output, 0);
        let result = report(&out, "contract-report.json");
        assert_eq!(result["findings"], json!([]), "{sources:?}");
    }
}

#[test]
fn contract_routes_json_config_paths_and_doctor_validation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let config_dir = root.join("config");
    let chrome = root.join("chrome");
    fs::write(&chrome, "#!/bin/sh\nprintf 'Chromium 151.0.7922.34\\n'\n").unwrap();
    fs::set_permissions(&chrome, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(&config_dir).unwrap();
    fs::write(
        config_dir.join("routes.json"),
        r#"["GET /api/from-config"]"#,
    )
    .unwrap();
    fs::write(
        root.join("cli.json"),
        r#"["GET /api/from-cli", "POST /api/items"]"#,
    )
    .unwrap();
    let config = config_dir.join("poke.toml");
    let out = root.join("out");
    let contract = |cli: &[&str]| {
        poke()
            .current_dir(root)
            .args(["contract", "--config"])
            .arg(&config)
            .arg("--out")
            .arg(&out)
            .args(cli)
            .output()
            .unwrap()
    };
    let doctor = |helm: &Path| {
        poke()
            .current_dir(root)
            .args(["doctor", "--json", "--chrome"])
            .arg(&chrome)
            .arg("--config")
            .arg(&config)
            .env("POKE_HELM", helm)
            .output()
            .unwrap()
    };
    fs::write(&config, "[contract]\nroutes_json = 'routes.json'\n").unwrap();
    status(&contract(&[]), 0);
    assert_eq!(
        report(&out, "contract-report.json")["sources"]["routes_json"],
        1
    );
    let output = doctor(&root.join("unavailable-helm"));
    status(&output, 0);
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["helm"]["status"], "warning");
    assert_eq!(json["config"]["status"], "ok");
    fs::write(
        config_dir.join("openapi.yaml"),
        "openapi: 3.1.0\npaths:\n  /api/from-config:\n    get: {}\n",
    )
    .unwrap();
    fs::write(&config, "[contract]\nopenapi = 'openapi.yaml'\nroutes_json = 'routes.json'\nopenapi_scope = 'partial'\n").unwrap();
    let output = doctor(Path::new("/bin/echo"));
    status(&output, 0);
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["helm"]["status"], "warning");
    assert_eq!(json["config"]["status"], "ok");
    status(&contract(&[]), 0);
    for invalid in ["missing.json", "."] {
        fs::write(&config, format!("[contract]\nroutes_json = '{invalid}'\n")).unwrap();
        status(&contract(&[]), 2);
        status(&contract(&["--routes-json", "cli.json"]), 0);
        assert_eq!(
            report(&out, "contract-report.json")["sources"]["routes_json"],
            2
        );
        let output = doctor(&root.join("unavailable-helm"));
        status(&output, 1);
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            json["config"]["detail"]
                .as_str()
                .unwrap()
                .contains("contract.routes_json")
        );
    }
}

#[test]
fn contract_compares_routes_json_and_router_union_with_openapi() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let out = root.join("out");
    let routes = root.join("routes.json");
    fs::write(
        root.join("openapi.yaml"),
        "openapi: 3.1.0\npaths:\n  /api/items/{id}:\n    get: {}\n  /api/items:\n    post: {}",
    )
    .unwrap();
    fs::write(
        root.join("router.go"),
        r#"package sample
func register(r Router) { r.Post("/api/items", handler) }"#,
    )
    .unwrap();
    let run = |scope: &str, extra: &[&str], code| {
        let output = poke()
            .current_dir(root)
            .args([
                "contract",
                "--openapi",
                "openapi.yaml",
                "--routes-json",
                "routes.json",
                "--openapi-scope",
                scope,
                "--out",
            ])
            .arg(&out)
            .args(extra)
            .output()
            .unwrap();
        status(&output, code);
        let report = report(&out, "contract-report.json");
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                assert_eq!(finding["rule"], "contract_router_openapi_drift");
                finding["endpoint"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>()
    };
    fs::write(&routes, r#"["GET /api/items/:name", "POST /api/extra"]"#).unwrap();
    assert_eq!(run("full", &[], 1), ["POST /api/extra", "POST /api/items"]);
    assert_eq!(run("partial", &[], 1), ["POST /api/items"]);
    assert_eq!(
        run("full", &["--router", "router.go"], 1),
        ["POST /api/extra"]
    );
    assert!(run("partial", &["--router", "router.go"], 0).is_empty());

    fs::write(&routes, r#"["GET /api/items/{name}", "POST /api/items"]"#).unwrap();
    for scope in ["full", "partial"] {
        assert!(run(scope, &[], 0).is_empty());
    }
    fs::write(&routes, r#"["GET /api/items/{name}"]"#).unwrap();
    assert!(run("full", &["--router", "router.go"], 0).is_empty());

    fs::write(&routes, "[]").unwrap();
    assert_eq!(
        run("partial", &[], 1),
        ["GET /api/items/:param", "POST /api/items"]
    );
}

#[test]
fn overlay_diff_matches_observations_and_keeps_ambiguous_occurrences() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    image::RgbImage::new(1, 1)
        .save(root.join("shot.png"))
        .unwrap();
    let finding = |actual: Value| {
        json!({
            "rule":"overlay_occlusion", "severity":"error", "route_id":"orders",
            "viewport":"360x800", "theme":"light", "selector":"#save", "actual":actual,
            "id":"untrusted",
        })
    };
    let audit = |findings: &[Value]| {
        json!({
            "schema_version":1, "summary":{"errors":findings.len()}, "findings":findings,
            "pages":[{"route_id":"orders","viewport":"360x800","theme":"light","screenshot":"shot.png"}],
        })
    };
    let compare = |base: &[Value], head: &[Value]| {
        for (name, findings) in [("base.json", base), ("head.json", head)] {
            fs::write(root.join(name), audit(findings).to_string()).unwrap();
        }
        status(
            &poke()
                .current_dir(root)
                .args([
                    "diff",
                    "--base",
                    "base.json",
                    "--head",
                    "head.json",
                    "--out",
                    "diff",
                ])
                .output()
                .unwrap(),
            i32::from(!head.is_empty()),
        );
        report(&root.join("diff"), "diff.json")
    };

    let mut id = Value::Null;
    for (before, after) in [(json!("24px"), json!("12px")), (json!(24), json!(12))] {
        let before = finding(before);
        let after = finding(after);
        for (base, head, direction) in [
            (&before, &after, "decreased"),
            (&after, &before, "increased"),
        ] {
            let comparison = compare(std::slice::from_ref(base), std::slice::from_ref(head));
            let changed = &comparison["changed_findings"];
            assert_eq!(changed.as_array().unwrap().len(), 1);
            assert_eq!(changed[0]["measurement_change"], direction);
            assert_eq!(changed[0]["base"], *base);
            assert_eq!(changed[0]["head"], *head);
            assert_eq!(comparison["new_findings"], json!([]));
            assert_eq!(comparison["resolved_findings"], json!([]));
            if id.is_null() {
                id = changed[0]["id"].clone();
            }
            assert_eq!(changed[0]["id"], id);
            assert_ne!(id, "untrusted");
        }
    }

    let before = finding(json!("center (12,20) occluded by floating #owner<&"));
    let after = finding(json!("center (25,30) occluded by floating #owner<&"));
    let base = std::slice::from_ref(&before);
    let comparison = compare(base, std::slice::from_ref(&after));
    assert_ne!(comparison["changed_findings"][0]["id"], id);
    assert!(
        comparison["changed_findings"][0]
            .get("measurement_change")
            .is_none()
    );
    let html = fs::read_to_string(root.join("diff/diff.html")).unwrap();
    assert!(html.contains("center (12,20) occluded by floating #owner&lt;&amp;"));
    assert!(html.contains("center (25,30) occluded by floating #owner&lt;&amp;"));
    let mut before_expected = before.clone();
    before_expected["expected"] = json!("old<&");
    let mut after_expected = before.clone();
    after_expected["expected"] = json!("new<&");
    let mut comparison = compare(&[before_expected], &[after_expected]);
    assert_eq!(comparison["changed_findings"].as_array().unwrap().len(), 1);
    let html = fs::read_to_string(root.join("diff/diff.html")).unwrap();
    assert!(
        html.contains("old&lt;&amp;") && html.contains("new&lt;&amp;"),
        "{html}"
    );
    let summary_file = root.join("summary-diff.json");
    let summarize = |comparison: &Value, code| {
        fs::write(&summary_file, comparison.to_string()).unwrap();
        let output = poke()
            .args(["summary", "--report"])
            .arg(&summary_file)
            .output()
            .unwrap();
        status(&output, code);
        assert_eq!(output.stdout.is_empty(), code == 2);
    };
    comparison["changed_findings"][0]["base"]["severity"] = json!("warning");
    comparison["base_summary"]["warnings"] = json!(1);
    comparison["base_summary"]["errors"] = json!(0);
    summarize(&comparison, 0);
    comparison["head_summary"]["errors"] = json!(0);
    summarize(&comparison, 2);
    comparison["head_summary"]["errors"] = json!(1);
    comparison["base_summary"]["warnings"] = json!(0);
    summarize(&comparison, 2);
    assert_eq!(compare(base, base)["changed_findings"], json!([]));
    assert_eq!(compare(base, &[])["resolved_findings"], json!(base));

    let mut other_control = after.clone();
    other_control["selector"] = json!("#cancel");
    let other_owner = finding(json!("center (25,30) occluded by floating #other"));
    for other in [other_control, other_owner] {
        let comparison = compare(base, std::slice::from_ref(&other));
        assert_eq!(comparison["new_findings"], json!([other]));
        assert_eq!(comparison["resolved_findings"], json!(base));
        assert_eq!(comparison["changed_findings"], json!([]));
    }

    let comparison = compare(base, &[after.clone(), before.clone()]);
    assert_eq!(
        comparison["ambiguous_findings"][0]["head"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for field in ["new_findings", "resolved_findings", "changed_findings"] {
        assert_eq!(comparison[field], json!([]));
    }
    assert_eq!(comparison, compare(base, &[before.clone(), after]));
    assert_eq!(
        compare(base, &[before.clone(), before.clone()])["ambiguous_findings"][0]["head"],
        json!([before, before])
    );
}

#[test]
fn saved_summary_limits_examples_and_rejects_malformed_reports() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.json");
    let mut findings: Vec<_> = (0..30)
        .map(|_| {
            json!({
                "rule":"overlay_occlusion", "severity":"error", "actual":"PRIVATE_DETAIL",
                "selector":format!("#save\u{1b}{}", "a".repeat(900)),
                "route_id":"orders", "viewport":"360x800", "theme":"light"
            })
        })
        .collect();
    findings.extend((0..10).map(|i| json!({"rule":format!("rule_{i}"), "severity":"warning"})));
    let mut report = json!({
        "schema_version":1, "pages":[], "findings":findings,
        "summary":{"pages_checked":1,"errors":30,"warnings":10},
    });
    let summarize = |value: &Value| {
        fs::write(&file, value.to_string()).unwrap();
        poke()
            .args(["summary", "--report"])
            .arg(&file)
            .output()
            .unwrap()
    };
    let output = summarize(&report);
    status(&output, 0);
    let text = std::str::from_utf8(&output.stdout).unwrap();
    for phrase in [
        "40 (30 errors, 10 warnings)",
        "+29 more occurrences",
        "+3 groups (3 occurrences)",
        "Full result:",
    ] {
        assert!(text.contains(phrase), "{text}");
    }
    assert!(!text.contains("PRIVATE_DETAIL"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.len() < 2000, "{text}");
    report["findings"].as_array_mut().unwrap().reverse();
    assert_eq!(summarize(&report).stdout, output.stdout);

    report["findings"][0]["rule"] = json!("route_timeout");
    let output = summarize(&report);
    status(&output, 0);
    assert!(output.stdout.starts_with(b"Incomplete audit"));
    report["summary"]["errors"] = json!(0);
    let output = summarize(&report);
    status(&output, 2);
    assert!(output.stdout.is_empty());
    status(
        &summarize(&json!({"schema_version":1,"regressions":[],"summary":{"regressions":0}})),
        2,
    );
}

#[test]
fn saved_diff_summary_checks_each_side_against_observations() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("diff.json");
    let summarize = |comparison: &Value, code| {
        fs::write(&file, comparison.to_string()).unwrap();
        let output = poke()
            .args(["summary", "--report"])
            .arg(&file)
            .output()
            .unwrap();
        status(&output, code);
        if code == 2 {
            assert!(output.stdout.is_empty());
        }
    };
    let error = json!({"rule":"overlay_occlusion", "severity":"error"});
    let warning = json!({"rule":"layout", "severity":"warning"});
    let shared = json!({
        "schema_version":1, "base":"localhost", "head":"localhost",
        "pages":[{"base_route_id":"root","head_route_id":"root","viewport":"800x600","theme":"light"}],
        "added_pages":[], "removed_pages":[["mobile","360x800","light"]],
        "base_summary":{"pages_checked":2,"errors":2,"warnings":1},
        "head_summary":{"pages_checked":1,"errors":2,"warnings":0},
        "new_findings":[], "resolved_findings":[],
        "ambiguous_findings":[{"base":[error],"head":[error,error]}],
        "uncompared_findings":{"base":[warning],"head":[]}
    });
    summarize(&shared, 0); // One unchanged base error is only in the totals.
    for (side, field, value) in [
        ("base_summary", "pages_checked", 1),
        ("base_summary", "warnings", 0),
        ("head_summary", "errors", 1),
    ] {
        let mut bad = shared.clone();
        bad[side][field] = json!(value);
        summarize(&bad, 2);
    }
    let mut chaos = shared;
    chaos["pages"] = json!([]);
    chaos["removed_pages"] = json!([]);
    chaos["base_summary"] = json!({"pages_checked":1,"errors":0,"warnings":0});
    chaos["ambiguous_findings"] = json!([]);
    chaos["uncompared_findings"] = json!({"base":[],"head":[error,error]});
    summarize(&chaos, 0);
    chaos["uncompared_findings"]["head"] = json!([error]);
    summarize(&chaos, 2);
    chaos.as_object_mut().unwrap().remove("head_summary");
    summarize(&chaos, 0);
}

#[test]
fn contract_only_binds_go_methods_that_forward_the_pattern() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("bind.go"),
        r#"
package example
import "net/http"
func (r *Router) bind(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
    mux.HandleFunc(pattern, middleware(handler))

}
func (r *Router) grouped(mux *http.ServeMux, pattern, action, role string, ops bool) {
    mux.HandleFunc(pattern, middleware(role))
}
func (r *Router) extended(mux *http.ServeMux, pattern, action, role string, ops bool, risk, priority int) {
    mux.HandleFunc(pattern, middleware(role))
}
func (r *Router) wrong(mux *http.ServeMux, pattern, action, role string, ops bool) {
    mux.HandleFunc(action, middleware(role))
}
func (r *Other) bind(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
    audit(pattern)
}
func (r *Router) record(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
    audit(pattern)
}
"#,
    )
    .unwrap();
    let router = r#"
package example
import "net/http"
func (r *Router) routes(mux *http.ServeMux) {
    const root = "/api/widgets"
    r.bind(mux, "GET "+root+"/{id}/objects", handler)
    r.bind(mux, "DELETE "+root+"/{id}/objects", handler)
    r.grouped(mux, "POST "+root+"/{id}/refresh", "refresh", "writer", true)
    r.extended(mux, "PUT "+root+"/{id}/edit", "edit", "writer", false, 1, 2)
    r.wrong(mux, "PATCH "+root+"/{id}/wrong", "DELETE /wrong", "writer", true)
    r.record(mux, "POST "+root+"/record", handler)
    audit(mux, "POST "+root+"/audit", handler)
}
func (r *Other) routes(mux *http.ServeMux) {
    r.bind(mux, "POST /api/widgets/other", handler)
}
"#;
    let run = |source: &str| {
        fs::write(root.join("routes.go"), source).unwrap();
        fs::write(
            root.join("api.yaml"),
            r#"
openapi: 3.1.0
paths:
  /api/widgets/{id}/objects: {get: {}, delete: {}}
  /api/widgets/{id}/refresh: {post: {}}
  /api/widgets/{id}/edit: {put: {}}
"#,
        )
        .unwrap();
        poke()
            .current_dir(root)
            .args([
                "contract",
                "--openapi",
                "api.yaml",
                "--router",
                "routes.go",
                "--out",
                ".",
            ])
            .output()
            .unwrap()
    };
    status(&run(router), 0);
    assert_eq!(report(root, "contract-report.json")["sources"]["router"], 4);
    for changed in [
        router.replace(
            r#"r.bind(mux, "DELETE "+root+"/{id}/objects", handler)"#,
            "",
        ),
        router.replace(r#""DELETE "+root"#, r#""PATCH "+root"#),
    ] {
        status(&run(&changed), 1);
        let result = report(root, "contract-report.json");
        assert!(
            result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["rule"] == "contract_router_openapi_drift"
                    && finding["endpoint"] == "DELETE /api/widgets/:param/objects")
        );
    }
    status(
        &run(&router.replace(
            r#""POST "+root+"/{id}/refresh""#,
            r#""PATCH "+root+"/{id}/refresh""#,
        )),
        1,
    );
    let result = report(root, "contract-report.json");
    assert_eq!(result["findings"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["findings"][0]["endpoint"],
        "PATCH /api/widgets/:param/refresh"
    );
    assert_eq!(
        result["findings"][1]["endpoint"],
        "POST /api/widgets/:param/refresh"
    );

    let wrapper = root.join("bind.go");
    let original = fs::read_to_string(&wrapper).unwrap();
    fs::write(
        &wrapper,
        original.replace(
            "mux.HandleFunc(pattern, middleware(handler))",
            "audit(pattern)",
        ),
    )
    .unwrap();
    status(&run(router), 1);
    let result = report(root, "contract-report.json");
    assert_eq!(result["sources"]["router"], 2);
    assert_eq!(
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["rule"] == "contract_router_openapi_drift")
            .count(),
        2
    );
}

#[test]
fn contract_explicit_mock_and_filtered_backend_keep_comparison_directions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("api.yaml"),
        "openapi: 3.1.0\npaths:\n  /api/items/{id}: {get: {}}\n",
    )
    .unwrap();
    fs::write(
        root.join("all.json"),
        r#"["GET /api/items/{id}","POST /api/items","GET /api/metrics"]"#,
    )
    .unwrap();
    // Select the public listener before giving its inventory to contract.
    fs::write(
        root.join("backend.json"),
        r#"["GET /api/items/{id}","POST /api/items"]"#,
    )
    .unwrap();
    fs::write(
        root.join("poke.toml"),
        "[contract]\nopenapi = 'api.yaml'\nopenapi_scope = 'partial'\nroutes_json = 'backend.json'\nmock_routes_json = 'mock.json'\napi_ref_from_openapi = true\n",
    )
    .unwrap();
    let run = |mock: &str, extra: &[&str]| {
        fs::write(root.join("mock.json"), mock).unwrap();
        poke()
            .current_dir(root)
            .args(["contract", "--config", "poke.toml", "--out", "."])
            .args(extra)
            .output()
            .unwrap()
    };
    let both = r#"{"routes":[{"method":"GET","path":"/api/items/:item"},"POST /api/items"]}"#;
    status(
        &run(
            both,
            &["--routes-json", "all.json", "--openapi-scope", "full"],
        ),
        1,
    );
    status(&run(both, &[]), 0);
    let clean = report(root, "contract-report.json");
    assert_eq!(clean["sources"]["routes_json"], 2);
    assert_eq!(clean["sources"]["mock_routes_json"], 2);
    assert_eq!(clean["metadata"]["static_sources"], json!([]));
    assert_eq!(
        clean["metadata"]["source_inputs"]["mock_routes_json"],
        "mock.json"
    );
    assert_eq!(
        clean["metadata"]["source_inputs"]["api_ref"],
        clean["metadata"]["source_inputs"]["openapi"]
    );
    let findings = clean["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "contract_apiref_missing");
    assert_eq!(findings[0]["endpoint"], "POST /api/items");

    status(&run(r#"["POST /api/items"]"#, &[]), 0);
    let removed = report(root, "contract-report.json");
    assert!(rule(&removed, "contract_mock_missing"));

    status(
        &run(r#"["POST /api/items","PATCH /api/items/{id}"]"#, &[]),
        1,
    );
    let changed = report(root, "contract-report.json");
    assert!(rule(&changed, "contract_mock_orphan"));
    assert!(rule(&changed, "contract_mock_missing"));
    assert!(rule(&changed, "contract_apiref_missing"));

    fs::write(
        root.join("scoped-reference.json"),
        r#"["GET /api/items/{id}"]"#,
    )
    .unwrap();
    fs::write(
        root.join("reference.ts"),
        r#"const rows = [["GET", "/api/items/{id}"]];"#,
    )
    .unwrap();
    let reference = |expected| {
        let output = poke()
            .current_dir(root)
            .args([
                "contract",
                "--routes-json",
                "scoped-reference.json",
                "--api-ref",
                "reference.ts",
                "--out",
                ".",
            ])
            .output()
            .unwrap();
        status(&output, expected);
        report(root, "contract-report.json")
    };
    assert_eq!(reference(0)["findings"], json!([]));
    fs::write(
        root.join("reference.ts"),
        r#"const rows = ["PATCH /api/items/{id}"];"#,
    )
    .unwrap();
    let scoped = reference(1);
    assert!(rule(&scoped, "contract_apiref_orphan"));
    assert!(rule(&scoped, "contract_apiref_missing"));
    assert_eq!(scoped["findings"].as_array().unwrap().len(), 2);

    let invalid = run(r#"["invalid"]"#, &["--mock-routes-json", "mock.json"]);
    status(&invalid, 2);
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--mock-routes-json entry 1"));
    fs::write(
        root.join("mock.ts"),
        r#"const table = ["GET /api/items/{id}", "POST /api/items"];"#,
    )
    .unwrap();
    status(&run(r#"["invalid"]"#, &["--mock", "mock.ts"]), 0);
    let override_result = report(root, "contract-report.json");
    assert_eq!(override_result["sources"]["mock"], 2);
    assert!(override_result["sources"].get("mock_routes_json").is_none());
    status(
        &run(
            both,
            &["--mock", "mock.ts", "--mock-routes-json", "mock.json"],
        ),
        2,
    );

    fs::write(root.join("backend.json"), r#"["POST /api/items"]"#).unwrap();
    status(&run(both, &[]), 1);
    assert!(rule(
        &report(root, "contract-report.json"),
        "contract_router_openapi_drift"
    ));
}

#[test]
fn contract_empty_mock_only_skips_reverse_check_for_static_extraction() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("backend.json"),
        r#"["GET /api/items","POST /other"]"#,
    )
    .unwrap();
    fs::write(root.join("empty.json"), "[]").unwrap();
    fs::write(root.join("empty.ts"), "const value = 42;").unwrap();
    fs::write(
        root.join("reference.ts"),
        r#"const rows = ["PUT /api/alien"];"#,
    )
    .unwrap();

    for (flag, input, skipped) in [
        ("--mock", "empty.ts", true),
        ("--mock-routes-json", "empty.json", false),
    ] {
        let output = poke()
            .current_dir(root)
            .args([
                "contract",
                "--routes-json",
                "backend.json",
                "--api-ref",
                "reference.ts",
                flag,
                input,
                "--out",
                ".",
            ])
            .output()
            .unwrap();
        status(&output, 1);
        let result = report(root, "contract-report.json");
        assert_eq!(result["metadata"]["mock_reverse_check_skipped"], skipped);
        assert!(rule(&result, "contract_apiref_orphan"));
        assert!(rule(&result, "contract_apiref_missing"));
        assert_eq!(rule(&result, "contract_incomplete_source"), skipped);
        let missing: Vec<_> = result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["rule"] == "contract_mock_missing")
            .map(|finding| finding["endpoint"].as_str().unwrap())
            .collect();
        assert_eq!(
            missing.as_slice(),
            if skipped {
                &[][..]
            } else {
                &["GET /api/items", "POST /other"]
            }
        );
        let markdown = fs::read_to_string(root.join("contract-report.md")).unwrap();
        assert_eq!(
            markdown.contains("Backend-to-mock comparison skipped"),
            skipped
        );
    }
}
