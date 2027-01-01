use super::{Server, audit, clicks, page, response, route, rules, stages};

fn fixture(request: &str) -> String {
    let path = request.split_whitespace().nth(1).unwrap();
    if path.starts_with("/click/") {
        return response("204 No Content", "", "");
    }
    let kind = path.trim_start_matches('/');
    let (more, details) = if kind == "occluded-more-scroll" {
        (
            r#"<button id="more">More</button>"#,
            r#"<div id="details">Summary</div>"#,
        )
    } else {
        ("", "")
    };
    let content = format!(
        r#"<header id="cover">Fixed header</header>
        <section>
          <button id="dirty">Change</button>
          {more}
          <button id="last">Last field</button>
        </section>
        <div id="bar" data-slot="save-bar" hidden>Pending changes {details}</div>"#
    );
    let body = if kind == "drawer-scroll" {
        format!(
            r#"<button id="open">Open drawer</button>
            <dialog data-slot="drawer-content" aria-label="Settings">
              <div data-slot="drawer-body">{content}</div>
            </dialog>"#
        )
    } else {
        content
    };
    page(&format!(
        r#"<style>
          main h1 {{ display: none; }}
          #open {{ margin: 100px 16px; }}
          #cover, #bar {{ position: fixed; inset-inline: 0; background: white; z-index: 1; }}
          #cover {{ top: 0; height: 64px; }}
          #bar {{ bottom: 0; height: 80px; }}
          section {{ position: relative; height: calc(100dvh + 219px); }}
          #dirty, #last {{ position: absolute; left: 16px; height: 32px; }}
          #dirty {{ top: 233px; }}
          #last {{ bottom: 112px; }}
          #more {{ position: absolute; bottom: 160px; right: 16px; height: 32px; width: 100px; }}
          #details {{ position: absolute; bottom: 80px; right: 0; width: 150px; height: 120px; background: orange; }}
          dialog {{ inset: 0; margin: 0; border: 0; padding: 0; width: 100%; height: 100%;
                    max-width: none; max-height: none; }}
          [data-slot="drawer-body"] {{ height: 100%; overflow: auto; }}
          .smooth {{ scroll-behavior: smooth; }}
        </style>
        {body}
        <script>
        const kind = {kind:?};
        const [dirty, last, bar, cover] = ['dirty', 'last', 'bar', 'cover']
            .map(id => document.getElementById(id));
        const drawer = document.querySelector('dialog');
        const more = document.getElementById('more');
        const host = drawer?.firstElementChild ?? document.scrollingElement;
        const record = event => navigator.sendBeacon(
            '/click/' + kind + '/' + event + '/' + innerWidth + 'x' + innerHeight + '/' +
            (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
        const startScrolled = () => {{
            host.classList.add('smooth');
            host.scrollTo({{top: 47, behavior: 'instant'}});
        }};
        if (drawer) {{
            document.getElementById('open').onclick = () => {{
                drawer.showModal();
                startScrolled();
            }};
            drawer.addEventListener('keydown', event => {{
                if (event.key !== 'Tab') return;
                if (document.activeElement !== (event.shiftKey ? dirty : last)) return;
                event.preventDefault();
                (event.shiftKey ? last : dirty).focus();
            }});
        }}
        if (kind === 'nonzero-scroll') startScrolled();
        if (kind === 'blocked-scroll') cover.style.height = '300px';
        if (kind === 'bad-clearance-scroll') last.style.bottom = '0';
        if (more) dirty.style.top = '350px';
        window.addEventListener('click', event => {{
            const other = event.target.closest('#cover, #last, #more, #bar');
            if (event.isTrusted && other) record('unexpected-' + other.id);
        }}, true);
        dirty.onclick = event => {{
            if (!event.isTrusted) return;
            record((bar.hidden ? 'dirty-' : 'revert-') + host.scrollTop + '-' + dirty.getBoundingClientRect().top);
            bar.hidden = !bar.hidden;
        }};
        let measured = false;
        const hitTest = document.elementFromPoint.bind(document);
        document.elementFromPoint = (x, y) => {{
            const hit = hitTest(x, y);
            const rect = last.getBoundingClientRect();
            if (!measured && !bar.hidden && x === rect.left + rect.width / 2 &&
                y === Math.min(rect.top + rect.height / 2, innerHeight - 1)) {{
                measured = true;
                const toggle = dirty.getBoundingClientRect();
                const underToggle = hitTest(toggle.left + toggle.width / 2, toggle.top + toggle.height / 2);
                let measurement = 'measure-' + host.scrollTop + '-' + toggle.top + '-' + underToggle?.id;
                if (more) {{
                    const r = more.getBoundingClientRect();
                    const underMore = hitTest(r.left + r.width / 2, r.top + r.height / 2);
                    const clearance = bar.getBoundingClientRect().top - rect.bottom;
                    measurement += '-more-' + underMore?.id + '-last-' + hit?.id + '-' + clearance;
                }}
                record(measurement);
            }}
            return hit;
        }};
        </script>"#
    ))
}

fn check_findings(report: &serde_json::Value, id: &str, expected: &[(&str, &str)]) {
    let findings = report["findings"].as_array().unwrap();
    for viewport in ["360x800", "1440x900"] {
        for theme in ["light", "dark"] {
            let mut actual: Vec<_> = findings
                .iter()
                .filter(|f| f["route_id"] == id && f["viewport"] == viewport && f["theme"] == theme)
                .map(|f| (f["rule"].as_str().unwrap(), f["selector"].as_str().unwrap()))
                .collect();
            actual.sort_unstable();
            assert_eq!(actual, expected, "{id} {viewport} {theme}");
        }
    }
}

fn check_scroll(command: &str) {
    let server = Server::start(fixture);
    let cases = [
        ("zero-scroll", "0-233"),
        ("nonzero-scroll", "47-186"),
        ("drawer-scroll", "47-186"),
    ];
    let routes: String = cases
        .iter()
        .map(|(id, _)| {
            let extra = if *id == "drawer-scroll" {
                "drawer_trigger = '#open'"
            } else {
                ""
            };
            route(id, Some("#dirty"), extra)
        })
        .collect();
    let report = audit(command, &routes, &server, 0);
    for (id, offset) in cases {
        stages(&report, id, ["passed", "hidden", "visible", "hidden"]);
        clicks(
            &server,
            id,
            &[
                &format!("dirty-{offset}"),
                "measure-219-14-cover",
                &format!("revert-{offset}"),
            ],
        );
    }

    let id = "occluded-more-scroll";
    let report = audit(command, &route(id, Some("#dirty"), ""), &server, 1);
    stages(&report, id, ["passed", "hidden", "visible", "hidden"]);
    check_findings(&report, id, &[("overlay_occlusion", "#more")]);
    clicks(
        &server,
        id,
        &[
            "dirty-0-350",
            "measure-219-131-dirty-more-details-last-last-32",
            "revert-0-350",
        ],
    );

    let id = "bad-clearance-scroll";
    let report = audit(command, &route(id, Some("#dirty"), ""), &server, 1);
    stages(&report, id, ["passed", "hidden", "visible", "hidden"]);
    check_findings(
        &report,
        id,
        &[
            ("overlay_occlusion", "#last"),
            ("savebar_clearance", "#last"),
        ],
    );
    clicks(
        &server,
        id,
        &["dirty-0-233", "measure-219-14-cover", "revert-0-233"],
    );

    let id = "blocked-scroll";
    let report = audit(command, &route(id, Some("#dirty"), ""), &server, 2);
    stages(
        &report,
        id,
        ["incomplete", "hidden", "not_reached", "not_reached"],
    );
    assert_eq!(rules(&report, id), ["route_error"; 4]);
    clicks(&server, id, &[]);
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_scroll_layout() {
    check_scroll("layout");
}

#[test]
#[ignore = "requires Chromium path in POKE_TEST_CHROME"]
fn savebar_scroll_run() {
    check_scroll("run");
}
