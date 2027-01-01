use crate::{
    cdp::{Cdp, required_str},
    config::{Redactions, Setup, SetupStep, parse_base},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::path::Path;

const MASK_SCREENSHOT: &str = r#"
secrets => {
    const encoder = new TextEncoder();
    const needles = secrets.map(secret => encoder.encode(secret));
    const mask = text => {
        const matches = [];
        for (const secret of secrets) {
            for (let start = text.indexOf(secret); start !== -1; start = text.indexOf(secret, start + 1)) {
                matches.push([start, start + secret.length]);
            }
        }
        const percent = text.includes('%'), form = text.includes('+');
        for (const plusAsSpace of [false, true]) {
            if (!(plusAsSpace ? form : percent)) continue;
            const bytes = [], offsets = [];
            for (let i = 0; i < text.length;) {
                const hex = text[i] === '%' ? text.slice(i + 1, i + 3) : '';
                if (/^[0-9a-f]{2}$/i.test(hex)) {
                    bytes.push(parseInt(hex, 16));
                    offsets.push(i);
                    i += 3;
                } else {
                    const ch = String.fromCodePoint(text.codePointAt(i));
                    for (const byte of encoder.encode(plusAsSpace && ch === '+' ? ' ' : ch)) {
                        bytes.push(byte);
                        offsets.push(i);
                    }
                    i += ch.length;
                }
            }
            offsets.push(text.length);
            for (const needle of needles) {
                for (let i = 0; i <= bytes.length - needle.length; i++) {
                    if (bytes[i] === needle[0] && needle.every((byte, j) => bytes[i + j] === byte)) {
                        matches.push([offsets[i], offsets[i + needle.length]]);
                    }
                }
            }
        }
        if (!matches.length) return text;
        matches.sort(([a], [b]) => a - b);
        let cursor = 0, output = '';
        for (const [start, end] of matches) {
            if (start >= cursor) output += text.slice(cursor, start) + '[REDACTED]';
            cursor = Math.max(cursor, end);
        }
        return output + text.slice(cursor);
    };
    const changes = [];
    const set = (get, put, value) => {
        const before = get();
        if (before == null || before === value) return;
        put(value);
        changes.push(() => { if (get() === value) put(before); });
    };
    const walk = root => {
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (node.nodeType === Node.TEXT_NODE) {
                if (!node.parentElement?.closest('style, script')) {
                    set(() => node.data, value => { node.data = value; }, mask(node.data));
                }
                continue;
            }
            if (node.matches('input:not([type=file]), textarea')) {
                set(() => node.value, value => { node.value = value; }, mask(node.value));
            }
            for (const key of ['placeholder', 'title', 'alt', 'aria-label', 'value']) {
                if (node.hasAttribute(key)) {
                    set(() => node.getAttribute(key), value => node.setAttribute(key, value), mask(node.getAttribute(key)));
                }
            }
            if (node.shadowRoot) walk(node.shadowRoot);
            if (node.matches('iframe, frame')) {
                if (node.contentDocument) walk(node.contentDocument);
                else set(() => node.style.visibility, value => { node.style.visibility = value; }, 'hidden');
            }
        }
    };
    const restore = () => {
        for (const undo of changes.reverse()) undo();
        delete window.__pokeRestoreScreenshot;
        return true;
    };
    window.__pokeRestoreScreenshot = restore;
    try {
        walk(document);
    } catch (error) {
        restore();
        throw error;
    }
    return true;
}
"#;

pub async fn screenshot(
    cdp: &mut Cdp,
    session: &str,
    path: &Path,
    redactions: &Redactions,
) -> Result<()> {
    let sensitive = !redactions.values().is_empty();
    if sensitive {
        let source = format!("({MASK_SCREENSHOT})({})", json!(redactions.values()));
        ensure!(
            cdp.eval(session, &source).await? == true,
            "could not mask screenshot"
        );
    }
    let capture = async {
        if sensitive {
            cdp.frames(session).await?;
        }
        cdp.call(
            Some(session),
            "Page.captureScreenshot",
            json!({
                "format":"png", "fromSurface":true, "captureBeyondViewport":false,
            }),
        )
        .await
    }
    .await;
    if sensitive {
        let restored = cdp
            .eval(session, "window.__pokeRestoreScreenshot?.()")
            .await?;
        ensure!(restored == true, "document changed during screenshot");
    }
    let response = capture?;
    std::fs::write(path, STANDARD.decode(required_str(&response, "data")?)?)?;
    Ok(())
}

pub async fn apply(
    cdp: &mut Cdp,
    session: &str,
    base_url: &str,
    setup: &Setup,
    first_visit: Option<&Path>,
    read_only: bool,
) -> Result<()> {
    let base = parse_base(base_url)?;
    let origin = base.origin().ascii_serialization();
    let has_credentials = !setup.cookies.is_empty() || !setup.local_storage.is_empty();
    if let Some(path) = first_visit {
        let failure = cdp.navigate(session, base.as_str(), "body").await?;
        screenshot(cdp, session, path, &setup.redactions()).await?;
        if let Some(failure) = failure
            && !has_credentials
        {
            anyhow::bail!("setup navigation returned HTTP {}", failure.status);
        }
    }
    for (index, cookie) in setup.cookies.iter().enumerate() {
        let result = cdp
            .call(
                Some(session),
                "Network.setCookie",
                json!({
                    "url":origin, "name":cookie.name, "value":cookie.value, "path":"/",
                    "secure":base.scheme() == "https",
                }),
            )
            .await;
        ensure!(
            result.is_ok_and(|response| response["success"] != false),
            "setup cookie {} rejected",
            index + 1
        );
    }
    let script = if setup.local_storage.is_empty() {
        None
    } else {
        let source = format!(
            r#"
            if (window === window.top && location.origin === {}) {{
                for (const [key, value] of Object.entries({})) localStorage.setItem(key, value);
            }}
        "#,
            json!(origin),
            json!(setup.local_storage)
        );
        let result = cdp
            .call(
                Some(session),
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": source}),
            )
            .await
            .ok()
            .context("could not register setup storage")?;
        Some(required_str(&result, "identifier")?.to_owned())
    };
    if first_visit.is_some() && has_credentials {
        cdp.call(Some(session), "Page.navigate", json!({"url":"about:blank"}))
            .await?;
    }
    if first_visit.is_none() || has_credentials {
        visit(cdp, session, &base).await?;
    }
    if let Some(identifier) = script {
        cdp.call(
            Some(session),
            "Page.removeScriptToEvaluateOnNewDocument",
            json!({"identifier":identifier}),
        )
        .await?;
    }

    for (index, step) in setup.steps.iter().enumerate() {
        let (params, optional) = match step {
            SetupStep::Selector { click, optional } => (json!({"selector":click}), *optional),
            SetupStep::Role {
                role,
                name,
                optional,
            } => (json!({"role":role, "name":name}), *optional),
        };
        let duration = if optional {
            250
        } else {
            cdp.budget.as_millis().saturating_sub(100)
        };
        let expression = format!(
            r#"new Promise(resolve => {{
            const step = {params}, end = performance.now() + {duration};
            const destructive = new RegExp({destructive}, 'i');
            const norm = value => String(value ?? '').trim().toLowerCase();
            const roleOf = el => el.getAttribute('role')?.trim().split(/\s+/)[0] ||
                (el.matches('button,input[type="button"],input[type="submit"],input[type="reset"]') ? 'button' :
                (el.matches('a[href]') ? 'link' : el.localName));
            const nameOf = el => el.getAttribute('aria-label') ||
                (el.getAttribute('aria-labelledby') || '').split(/\s+/).map(id => document.getElementById(id)?.textContent || '').join(' ').trim() ||
                el.textContent?.trim() || (el.localName === 'input' ? el.value : '');
            const check = () => {{
                if (location.origin !== {origin}) return resolve(null);
                const candidates = step.selector ? document.querySelectorAll(step.selector) : document.querySelectorAll('*');
                for (const el of candidates) {{
                    if (step.role && (norm(roleOf(el)) !== norm(step.role) || norm(nameOf(el)) !== norm(step.name))) continue;
                    if ({read_only} && ((el.form || el.closest('form,a[href]')) || destructive.test(nameOf(el) + ' ' + el.textContent))) continue;
                    if (!el.checkVisibility({{opacityProperty:true,visibilityProperty:true}}) || el.matches(':disabled') || el.closest('[aria-disabled="true"]')) continue;
                    el.scrollIntoView({{block:'nearest',inline:'nearest'}});
                    const box = el.getBoundingClientRect();
                    const x = (Math.max(0,box.left) + Math.min(innerWidth,box.right)) / 2;
                    const y = (Math.max(0,box.top) + Math.min(innerHeight,box.bottom)) / 2;
                    if (el.contains(document.elementFromPoint(x,y))) return resolve([x,y]);
                }}
                if (performance.now() >= end) return resolve(null);
                requestAnimationFrame(check);
            }};
            check();
        }})"#,
            origin = json!(origin),
            destructive = json!(crate::map::DESTRUCTIVE_LABEL)
        );
        let point = cdp
            .eval(session, &expression)
            .await
            .with_context(|| format!("setup step {}", index + 1))?;
        match (point[0].as_f64(), point[1].as_f64()) {
            (Some(x), Some(y)) => {
                cdp.click_at(session, (x, y)).await?;
                cdp.settle(session).await?;
            }
            _ if optional => (),
            _ => anyhow::bail!("setup step {} is missing or not actionable", index + 1),
        }
    }
    if setup.wait_modal_closed {
        let duration = cdp.budget.as_millis().saturating_sub(100);
        let expression = format!(
            r#"new Promise(resolve => {{
            const end = performance.now() + {duration};
            const check = () => {{
                if (location.origin !== {origin}) return resolve(false);
                if (!window.__pokeMapDom().modal_open) return resolve(true);
                if (performance.now() >= end) return resolve(false);
                requestAnimationFrame(check);
            }};
            check();
        }})"#,
            origin = json!(origin)
        );
        ensure!(
            cdp.eval(session, &expression).await? == true,
            "setup modal did not close"
        );
    }
    Ok(())
}

async fn visit(cdp: &mut Cdp, session: &str, url: &url::Url) -> Result<()> {
    if let Some(failure) = cdp.navigate(session, url.as_str(), "body").await? {
        anyhow::bail!("setup navigation returned HTTP {}", failure.status);
    }
    Ok(())
}

pub async fn snapshot(cdp: &mut Cdp, session: &str) -> Result<Value> {
    let result = cdp.eval(session, "window.__pokeMapDom()").await;
    let snapshot = match result {
        Ok(value) => value,
        Err(error) => {
            let (_, exceptions) = cdp.errors(session);
            return Err(error).with_context(|| exceptions.join("\n"));
        }
    };
    ensure!(snapshot.is_object(), "missing DOM map");
    Ok(snapshot)
}
