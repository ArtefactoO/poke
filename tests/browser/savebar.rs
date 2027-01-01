use super::{Server, page, response, rules};
use serde_json::Value;
use std::{env, fs, process::Command};

#[path = "savebar_scroll.rs"]
mod scroll;

fn fixture(request: &str) -> String {
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    if path.starts_with("/click/") {
        return response("204 No Content", "", "");
    }
    if path == "/http-error" {
        return response("404 Not Found", "", "missing");
    }
    let kind = path.split('?').next().unwrap().trim_start_matches('/');
    let controls = if kind == "drawer" {
        r#"<button id="open" onclick="drawer.showModal()">Open</button>
           <dialog id="drawer" data-slot="drawer-content"><button id="dirty">Change</button></dialog>"#
    } else if kind == "before-drawer" {
        r#"<button id="dirty">Change</button><button id="undo">Undo</button>
           <button id="open" onclick="bar.hidden = true; drawer.showModal()">Open</button>
           <dialog id="drawer" data-slot="drawer-content">Drawer</dialog>"#
    } else if kind == "child-targets" {
        r#"<button id="dirty"><span>Change</span></button>"#
    } else if kind.starts_with("hover-") || kind.starts_with("blur-") {
        r#"<style>button { width: 90px }</style>
           <button id="dirty">Change</button><button id="undo">Undo</button><button id="other">Other</button>"#
    } else {
        r#"<button id="dirty">Change</button><button id="undo">Undo</button>"#
    };
    let bar_controls = if kind == "child-targets" {
        r#"<button id="undo"><span>Undo</span></button>"#
    } else {
        ""
    };
    page(&format!(
        r#"{controls}
        <input aria-label="Marker" value="savebar-fixture-marker">
        <div data-slot="save-bar" hidden>Hidden duplicate</div>
        <div id="bar" data-slot="save-bar" hidden>Pending changes {bar_controls}</div>
        <script>
        const kind = {kind:?};
        const bar = document.querySelector('#bar');
        const record = action => navigator.sendBeacon(
            '/click/' + kind + '/' + action + '/' + innerWidth + 'x' + innerHeight + '/' +
            (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
        if (kind === 'initial') bar.hidden = false;
        if (kind === 'vanishes') {{
            document.querySelector('#undo').scrollIntoViewIfNeeded = () => {{ bar.hidden = true; }};
        }}
        const dirty = document.querySelector('#dirty');
        const undo = document.querySelector('#undo');
        const other = document.querySelector('#other');
        if (kind.startsWith('blur-') || kind === 'child-targets') {{
            for (const name of ['mousedown', 'mouseup']) {{
                window.addEventListener(name, event => {{
                    if (event.isTrusted) record(name + '-' + event.buttons);
                }}, true);
            }}
            const add = window.addEventListener;
            window.addEventListener = function(type, listener, options) {{
                add.call(this, type, listener, options);
                if (type === 'click' && options?.signal) {{
                    options.signal.addEventListener('abort', () => record('unwatch'), {{once: true}});
                }}
            }};
        }}
        if (kind.startsWith('intercept-')) {{
            for (const control of [dirty, undo]) {{
                const add = control.addEventListener;
                control.addEventListener = function(type, listener, options) {{
                    add.call(this, type, listener, options);
                    if (type === 'click' && options?.signal) {{
                        options.signal.addEventListener('abort', () => record('unwatch-' + this.id), {{once: true}});
                    }}
                }};
            }}
            document.addEventListener('click', event => {{
                if (!event.isTrusted || kind !== 'intercept-' + event.target.id) return;
                record('capture-' + event.target.id + '-' + event.eventPhase);
                bar.hidden = event.target === undo;
                event.stopPropagation();
            }}, true);
        }}
        if (kind === 'hover-replace-revert') undo.onmouseenter = () => {{ undo.hidden = true; }};
        if (kind === 'hover-hide-bar') undo.onmouseenter = () => {{ bar.hidden = true; }};
        if (kind === 'hover-disable-dirty') dirty.onmouseenter = () => {{
            dirty.disabled = true;
            bar.hidden = false;
        }};
        if (kind === 'hover-replace-dirty') dirty.onmouseenter = () => {{
            const replacement = dirty.cloneNode(true);
            replacement.onclick = event => {{
                if (event.isTrusted) record('replacement');
                bar.hidden = false;
            }};
            dirty.replaceWith(replacement);
        }};
        if (kind === 'blur-revert') dirty.onblur = () => {{ bar.hidden = true; undo.remove(); }};
        if (kind === 'blur-dirty') {{
            other.focus();
            other.onblur = () => {{ bar.hidden = false; dirty.remove(); }};
        }}
        const clickName = (event, name) =>
            kind === 'child-targets' && event.target.tagName === 'SPAN' ? name + '-child' : name;
        dirty.addEventListener('click', event => {{
            if (!event.isTrusted) return;
            record(clickName(event, 'dirty'));
            if (kind === 'never' || document.querySelector('input').value !== 'savebar-fixture-marker') return;
            if (kind === 'reload-dirty') location.reload();
            bar.hidden = !bar.hidden;
        }});
        const stopAtUndo = kind.startsWith('undo-stop-');
        undo?.addEventListener('click', event => {{
            if (!event.isTrusted) return;
            if (stopAtUndo) {{
                bar.remove();
                record('undo-target-' + event.eventPhase);
                if (kind === 'undo-stop-immediate') event.stopImmediatePropagation();
                else event.stopPropagation();
                return;
            }}
            record(clickName(event, 'undo'));
            if (kind === 'reload') location.reload();
            else if (kind === 'child-targets') bar.remove();
            else if (kind !== 'stays') bar.hidden = true;
        }}, stopAtUndo);
        other?.addEventListener('click', event => {{
            if (!event.isTrusted) return;
            record('other');
            bar.hidden = true;
        }});
        document.addEventListener('keydown', e => {{
            if (e.key === 'Escape' && kind === 'legacy') record('escape');
        }});
        </script>"#
    ))
}

fn route(id: &str, revert: Option<&str>, extra: &str) -> String {
    let revert = revert.map_or_else(String::new, |selector| {
        format!("savebar_revert_trigger = {selector:?}")
    });
    let path = if id == "same" {
        format!("/{id}?token=savebar-fixture-marker")
    } else {
        format!("/{id}")
    };
    format!(
        "[[routes]]\nid = {id:?}\npath = {path:?}\nsavebar_trigger = \"#dirty\"\n{revert}\n{extra}\n"
    )
}

fn audit(command: &str, routes: &str, server: &Server, code: i32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("test.poke.toml");
    let out = dir.path().join("report");
    let quality = dir.path().join("quality.json");
    fs::write(
        &config,
        format!(
            r#"name = "savebar-regression"
base_url = "http://{}"
viewports = ["360x800", "1440x900"]
themes = ["light", "dark"]
[timeouts]
network_quiet_ms = 80
step_timeout_ms = 1400
[setup.local_storage]
marker = "savebar-fixture-marker"
word = "visible"
{routes}
"#,
            server.address
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_poke"))
        .args([command, "--no-axe", "--chrome"])
        .arg(env::var_os("POKE_TEST_CHROME").expect("POKE_TEST_CHROME"))
        .arg("--config")
        .arg(config)
        .arg("--out")
        .arg(&out)
        .args(["--annotations", "github", "--gitlab-codequality"])
        .arg(&quality)
        .output()
        .unwrap();
    let raw = fs::read_to_string(out.join("report.json")).unwrap();
    let report: Value = serde_json::from_str(&raw).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let quality = fs::read_to_string(quality).unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{command}: {}\n{}\nloopback events: {:?}",
        String::from_utf8_lossy(&output.stderr),
        report["findings"],
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with("POST /click/"))
            .collect::<Vec<_>>()
    );
    for artifact in [&raw, stdout.as_ref(), &quality] {
        assert!(!artifact.contains("savebar-fixture-marker"));
    }
    for rule in report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule"].as_str())
        .filter(|rule| rule.starts_with("savebar_transition_"))
    {
        assert!(stdout.contains(rule), "{stdout}");
        assert!(quality.contains(rule), "{quality}");
    }
    assert_eq!(report["schema_version"], 1);
    report
}

fn stages(report: &Value, id: &str, expected: [&str; 4]) {
    let cases: Vec<_> = report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|page| page["route_id"] == id)
        .collect();
    assert_eq!(cases.len(), 4, "{id}");
    for case in cases {
        let savebar = &case["savebar"];
        let actual = [
            &savebar["status"],
            &savebar["initial"]["status"],
            &savebar["after_trigger"]["status"],
            &savebar["after_revert"]["status"],
        ];
        assert_eq!(actual, expected, "{id}: {case}");
    }
}

fn clicks(server: &Server, id: &str, expected: &[&str]) {
    let requests = server.requests.lock().unwrap();
    for size in ["360x800", "1440x900"] {
        for theme in ["light", "dark"] {
            let prefix = format!("POST /click/{id}/");
            let suffix = format!("/{size}/{theme}");
            let actual: Vec<_> = requests
                .iter()
                .filter_map(|r| r.strip_prefix(&prefix)?.strip_suffix(&suffix))
                .collect();
            assert_eq!(actual, expected, "{id} {size} {theme}");
        }
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_run_confirms_same_control_and_explicit_revert() {
    let server = Server::start(fixture);
    let report = audit(
        "run",
        &(route("same", Some("#dirty"), "")
            + &route("separate", Some("#undo"), "")
            + &route("child-targets", Some("#undo"), "")),
        &server,
        0,
    );
    for id in ["same", "separate", "child-targets"] {
        stages(&report, id, ["passed", "hidden", "visible", "hidden"]);
    }
    clicks(&server, "same", &["dirty", "dirty"]);
    clicks(&server, "separate", &["dirty", "undo"]);
    clicks(
        &server,
        "child-targets",
        &[
            "mousedown-1",
            "mouseup-0",
            "dirty-child",
            "unwatch",
            "mousedown-1",
            "mouseup-0",
            "undo-child",
            "unwatch",
        ],
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_layout_checks_failures_drawer_and_legacy_behavior() {
    let server = Server::start(fixture);
    let mut routes = route("legacy", None, "escape_after_dirty = true");
    routes += &route("drawer", Some("#dirty"), "drawer_trigger = \"#open\"");
    routes += &route("before-drawer", Some("#undo"), "drawer_trigger = \"#open\"");
    for id in [
        "never",
        "stays",
        "initial",
        "reload",
        "reload-dirty",
        "vanishes",
    ] {
        routes += &route(id, Some("#undo"), "");
    }
    routes += r#"
[[ignore]]
rule = "savebar_transition_initially_visible"
reason = "SaveBar transition checks must still report a failure"
"#;
    let report = audit("layout", &routes, &server, 1);
    assert_eq!(report["summary"]["suppressed"], 0);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |finding| finding["rule"] == "savebar_transition_initially_visible"
                    && finding["actual"] == "SaveBar is already [REDACTED]"
            )
    );
    for (id, rule, states, actions) in [
        (
            "never",
            "did_not_appear",
            ["failed", "hidden", "hidden", "not_reached"],
            &["dirty"][..],
        ),
        (
            "stays",
            "did_not_hide",
            ["failed", "hidden", "visible", "visible"],
            &["dirty", "undo"][..],
        ),
        (
            "initial",
            "initially_visible",
            ["failed", "visible", "not_reached", "not_reached"],
            &[][..],
        ),
        (
            "vanishes",
            "disappeared_before_revert",
            ["failed", "hidden", "visible", "not_reached"],
            &["dirty"][..],
        ),
        (
            "reload-dirty",
            "document_changed",
            ["failed", "hidden", "document_changed", "not_reached"],
            &["dirty"][..],
        ),
        (
            "reload",
            "document_changed",
            ["failed", "hidden", "visible", "document_changed"],
            &["dirty", "undo"][..],
        ),
    ] {
        let rule = format!("savebar_transition_{rule}");
        assert!(rules(&report, id).contains(&rule), "missing {rule}");
        stages(&report, id, states);
        clicks(&server, id, actions);
    }
    stages(&report, "drawer", ["passed", "hidden", "visible", "hidden"]);
    clicks(&server, "drawer", &["dirty", "dirty"]);
    stages(
        &report,
        "before-drawer",
        ["passed", "hidden", "visible", "hidden"],
    );
    clicks(&server, "before-drawer", &["dirty", "undo"]);
    assert!(
        report["pages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["route_id"] == "legacy")
            .all(|p| p.get("savebar").is_none())
    );
    clicks(&server, "legacy", &["dirty", "escape"]);
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_layout_distinguishes_unavailable_actions_and_unreached_routes() {
    let server = Server::start(fixture);
    let report = audit(
        "layout",
        &(route("unavailable", Some("#missing"), "")
            + &route("http-error", Some("#undo"), "")
            + &route("invalid-selector", Some("["), "")),
        &server,
        2,
    );
    stages(
        &report,
        "unavailable",
        ["incomplete", "hidden", "visible", "not_reached"],
    );
    stages(&report, "http-error", ["not_reached"; 4]);
    clicks(&server, "unavailable", &["dirty"]);
    clicks(&server, "http-error", &[]);
    stages(&report, "invalid-selector", ["not_reached"; 4]);
    clicks(&server, "invalid-selector", &[]);
    for id in ["unavailable", "http-error", "invalid-selector"] {
        assert!(
            rules(&report, id)
                .iter()
                .any(|rule| matches!(rule.as_str(), "route_error" | "route_timeout"))
        );
    }
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_r2_rejects_missing_clicks_in_both_stages() {
    let server = Server::start(fixture);
    let mut routes = String::new();
    for id in [
        "hover-replace-revert",
        "blur-revert",
        "hover-disable-dirty",
        "hover-replace-dirty",
        "blur-dirty",
    ] {
        routes += &route(id, Some("#undo"), "");
    }
    let report = audit("run", &routes, &server, 2);
    for id in ["hover-replace-revert", "blur-revert"] {
        stages(
            &report,
            id,
            ["incomplete", "hidden", "visible", "not_reached"],
        );
    }
    for id in ["hover-disable-dirty", "hover-replace-dirty", "blur-dirty"] {
        stages(
            &report,
            id,
            ["incomplete", "hidden", "not_reached", "not_reached"],
        );
    }
    clicks(&server, "hover-replace-revert", &["dirty"]);
    clicks(&server, "hover-disable-dirty", &[]);
    clicks(&server, "hover-replace-dirty", &[]);
    clicks(
        &server,
        "blur-revert",
        &[
            "mousedown-1",
            "mouseup-0",
            "dirty",
            "unwatch",
            "mousedown-1",
            "mouseup-0",
            "unwatch",
        ],
    );
    clicks(
        &server,
        "blur-dirty",
        &["mousedown-1", "mouseup-0", "unwatch"],
    );
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_r2_rejects_panel_hidden_during_hover() {
    let server = Server::start(fixture);
    let report = audit(
        "layout",
        &route("hover-hide-bar", Some("#undo"), ""),
        &server,
        1,
    );
    assert!(
        rules(&report, "hover-hide-bar")
            .iter()
            .any(|rule| rule == "savebar_transition_disappeared_before_revert")
    );
    stages(
        &report,
        "hover-hide-bar",
        ["failed", "hidden", "visible", "not_reached"],
    );
    clicks(&server, "hover-hide-bar", &["dirty"]);
}

fn check_savebar_click_delivery(command: &str) {
    let server = Server::start(fixture);
    let report = audit(
        command,
        &(route("separate", Some("#undo"), "")
            + &route("child-targets", Some("#undo"), "")
            + &route("undo-stop-propagation", Some("#undo"), "")),
        &server,
        0,
    );
    for id in ["separate", "child-targets", "undo-stop-propagation"] {
        stages(&report, id, ["passed", "hidden", "visible", "hidden"]);
    }
    clicks(&server, "separate", &["dirty", "undo"]);
    clicks(
        &server,
        "undo-stop-propagation",
        &["dirty", "undo-target-2"],
    );

    let report = audit(
        command,
        &(route("intercept-dirty", Some("#undo"), "")
            + &route("intercept-undo", Some("#undo"), "")),
        &server,
        2,
    );
    stages(
        &report,
        "intercept-dirty",
        ["incomplete", "hidden", "not_reached", "not_reached"],
    );
    stages(
        &report,
        "intercept-undo",
        ["incomplete", "hidden", "visible", "not_reached"],
    );
    for id in ["intercept-dirty", "intercept-undo"] {
        assert_eq!(rules(&report, id), ["route_error"; 4], "{id}");
    }
    clicks(
        &server,
        "intercept-dirty",
        &["capture-dirty-1", "unwatch-dirty"],
    );
    clicks(
        &server,
        "intercept-undo",
        &["dirty", "unwatch-dirty", "capture-undo-1", "unwatch-undo"],
    );
    clicks(
        &server,
        "child-targets",
        &[
            "mousedown-1",
            "mouseup-0",
            "dirty-child",
            "unwatch",
            "mousedown-1",
            "mouseup-0",
            "undo-child",
            "unwatch",
        ],
    );

    let id = "undo-stop-immediate";
    let report = audit(command, &route(id, Some("#undo"), ""), &server, 2);
    assert_eq!(rules(&report, id), ["route_error"; 4], "{id}");
    stages(
        &report,
        id,
        ["incomplete", "hidden", "visible", "not_reached"],
    );
    clicks(&server, id, &["dirty", "undo-target-2"]);
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_r3_layout_requires_click_delivery() {
    check_savebar_click_delivery("layout");
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_r3_run_requires_click_delivery() {
    check_savebar_click_delivery("run");
}

#[test]
fn savebar_config_rejects_invalid_combinations_before_starting_browser() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("test.poke.toml");
    for (fields, diagnostic) in [
        (
            "savebar_revert_trigger = '#undo'",
            "requires a nonempty savebar_trigger",
        ),
        (
            "savebar_trigger = '  '\nsavebar_revert_trigger = '#undo'",
            "requires a nonempty savebar_trigger",
        ),
        (
            "savebar_trigger = '#dirty'\nsavebar_revert_trigger = '  '",
            "savebar_revert_trigger must be a nonempty CSS selector",
        ),
        (
            "savebar_trigger = '#dirty'\nsavebar_revert_trigger = '#undo'\nescape_after_dirty = true",
            "cannot be combined with escape_after_dirty",
        ),
    ] {
        fs::write(&config, format!(
            "name = 'invalid'\nbase_url = 'http://127.0.0.1:1'\n[[routes]]\nid = 'page'\npath = '/'\n{fields}\n"
        )).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_poke"))
            .args(["layout", "--config"])
            .arg(&config)
            .arg("--out")
            .arg(dir.path().join("report"))
            .args(["--chrome", "/missing/chrome"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
}
