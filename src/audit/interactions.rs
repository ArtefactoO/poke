use super::{Case, visible};
use crate::{
    cdp::{Cdp, required_str},
    config::{Config, Thresholds},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::HashMap;

async fn snapshot_toolbar(
    cdp: &mut Cdp,
    session: &str,
    thresholds: &Thresholds,
) -> Result<Vec<Value>> {
    let v = cdp
        .eval(
            session,
            &format!(
                "window.__pokeSnapshotToolbar({})",
                json!(thresholds.toolbar_selectors)
            ),
        )
        .await?;
    Ok(v.as_array().context("missing toolbar snapshot")?.clone())
}

pub(super) async fn probe(
    cdp: &mut Cdp,
    session: &str,
    case: &mut Case<'_>,
    config: &Config,
    metrics: &mut Value,
    mut savebar: Option<&mut Value>,
) -> Result<()> {
    let route = case.route;
    if savebar.is_some() {
        for (field, selector) in [
            ("savebar_trigger", route.savebar_trigger.as_deref().unwrap()),
            (
                "savebar_revert_trigger",
                route.savebar_revert_trigger.as_deref().unwrap(),
            ),
        ] {
            let valid = cdp.eval(session, &format!(
                "(() => {{ try {{ document.querySelector({}); return true; }} catch {{ return false; }} }})()",
                json!(selector)
            )).await.map_err(|_| anyhow::anyhow!("could not validate {field}"))?;
            ensure!(valid == true, "{field} is not a valid CSS selector");
        }
    }
    if let Some(trigger) = &route.search_trigger {
        let point = cdp.point(session, trigger).await?;
        let before = snapshot_toolbar(cdp, session, &config.thresholds).await?;
        cdp.click_at(session, point).await?;
        cdp.settle(session).await?;
        let after = snapshot_toolbar(cdp, session, &config.thresholds).await?;
        let before: HashMap<_, _> = before
            .iter()
            .filter_map(|v| Some((v["key"].as_str()?, v)))
            .collect();
        for control in &after {
            let Some(selector) = control["key"].as_str() else {
                continue;
            };
            let Some(original) = before.get(selector) else {
                continue;
            };
            let delta = ["x", "y"].map(|axis| {
                control[axis].as_f64().unwrap_or_default()
                    - original[axis].as_f64().unwrap_or_default()
            });
            if delta[0].abs().max(delta[1].abs()) > config.thresholds.toolbar_shift_max_px {
                case.error(
                    "toolbar_shift",
                    selector,
                    Value::Null,
                    format!("Δx={:.1}px, Δy={:.1}px", delta[0], delta[1]),
                    format!(
                        "movement <= {}px per axis",
                        config.thresholds.toolbar_shift_max_px
                    ),
                );
            }
        }
        if (route.savebar_trigger.is_some() || route.drawer_trigger.is_some())
            && visible(cdp, session, trigger).await?
        {
            cdp.click(session, trigger).await?;
            cdp.settle(session).await?;
        }
    }

    let mut dirty = false;
    if let Some(trigger) = &route.savebar_trigger
        && (route.drawer_trigger.is_none() || visible(cdp, session, trigger).await?)
    {
        dirty_action(cdp, session, case, config, trigger, savebar.as_deref_mut()).await?;
        dirty = true;
    }

    if let Some(trigger) = &route.drawer_trigger {
        cdp.click(session, trigger).await?;
        cdp.settle(session).await?;
        let drawer = case.inspect(cdp, session, config).await?;
        metrics["drawer_widths"] = drawer["drawer_widths"].clone();
        if let Some(trigger) = &route.savebar_trigger
            && !dirty
        {
            dirty_action(cdp, session, case, config, trigger, savebar).await?;
            dirty = true;
        }
    }
    if dirty && route.escape_after_dirty {
        cdp.key(session, "Escape").await?;
        cdp.settle(session).await?;
        case.inspect(cdp, session, config).await?;
    }
    Ok(())
}

const SAVE_BAR: &str = r#"[data-slot="save-bar"]"#;

pub(super) fn unreached() -> Value {
    json!({
        "status": "not_reached",
        "initial": {"status": "not_reached"},
        "after_trigger": {"status": "not_reached"},
        "after_revert": {"status": "not_reached"},
    })
}

async fn dirty_action(
    cdp: &mut Cdp,
    session: &str,
    case: &mut Case<'_>,
    config: &Config,
    trigger: &str,
    stages: Option<&mut Value>,
) -> Result<()> {
    if let Some(stages) = stages {
        let revert = case.route.savebar_revert_trigger.as_deref().unwrap();
        return transition(cdp, session, case, config, trigger, revert, stages).await;
    }
    cdp.click(session, trigger).await?;
    cdp.settle(session).await?;
    case.inspect(cdp, session, config).await?;
    Ok(())
}

async fn document_loader(cdp: &mut Cdp, session: &str) -> Result<String> {
    let reply = cdp
        .call(Some(session), "Page.getFrameTree", json!({}))
        .await
        .map_err(|_| {
            anyhow::anyhow!("could not identify the main document for the SaveBar check")
        })?;
    Ok(required_str(&reply["frameTree"]["frame"], "loaderId")?.to_owned())
}

async fn observe(cdp: &mut Cdp, session: &str, loader: &str) -> Result<&'static str> {
    let state = cdp.eval(session, "window.__pokeSaveBarVisible()").await;
    if document_loader(cdp, session).await? != loader {
        return Ok("document_changed");
    }
    match state.ok().and_then(|value| value.as_bool()) {
        Some(true) => Ok("visible"),
        Some(false) => Ok("hidden"),
        None => anyhow::bail!("could not observe SaveBar after stabilization"),
    }
}

const WATCH_CLICK: &str = r#"(selector, x, y) => {
    const control = document.querySelector(selector);
    const actionable = () => control
        && document.querySelector(selector) === control
        && control.checkVisibility({opacityProperty: true, visibilityProperty: true})
        && !control.matches(':disabled')
        && !control.closest('[aria-disabled="true"]')
        && control.contains(document.elementFromPoint(x, y));
    if (!actionable()) return false;
    const watch = new AbortController();
    let clicked = false;
    const finish = () => {
        watch.abort();
        delete window.__pokeSaveBarClick;
        return clicked;
    };
    window.addEventListener('pagehide', finish, {signal: watch.signal});
    window.__pokeSaveBarClick = {
        arm(expectedVisible) {
            if (!actionable()) return 'unavailable';
            if (window.__pokeSaveBarVisible() !== expectedVisible) return 'visibility_changed';
            window.addEventListener('click', event => {
                if (clicked || !event.isTrusted || event.button !== 0 || event.detail !== 1) return;
                const path = event.composedPath();
                if (!path.includes(control)) {
                    event.preventDefault();
                    event.stopImmediatePropagation();
                    return;
                }
                // The event can still be stopped before it reaches its target.
                path[0].addEventListener('click', delivered => {
                    if (delivered === event && delivered.isTrusted && delivered.eventPhase === Event.AT_TARGET) {
                        clicked = true;
                    }
                }, {capture: true, signal: watch.signal});
            }, {capture: true, signal: watch.signal});
            return 'ready';
        },
        finish
    };
    return true;
}"#;

enum SaveBarClick {
    Delivered,
    VisibilityChanged,
}

async fn mouse_event(
    cdp: &mut Cdp,
    session: &str,
    (x, y): (f64, f64),
    event: (&str, &str, u8, u8),
) -> Result<()> {
    let (kind, button, buttons, count) = event;
    cdp.call(
        Some(session),
        "Input.dispatchMouseEvent",
        json!({
            "type": kind, "x": x, "y": y, "button": button, "buttons": buttons, "clickCount": count,
        }),
    )
    .await?;
    Ok(())
}

async fn guarded_click(
    cdp: &mut Cdp,
    session: &str,
    loader: &str,
    selector: &str,
    expected_visible: bool,
) -> Result<SaveBarClick> {
    let point = cdp.point(session, selector).await?;
    ensure!(
        document_loader(cdp, session).await? == loader,
        "document changed"
    );
    let setup = format!(
        "({WATCH_CLICK})({}, {}, {})",
        json!(selector),
        point.0,
        point.1
    );
    let mut press_attempted = false;
    let action = async {
        ensure!(
            cdp.eval(session, &setup).await? == true,
            "control unavailable before hover"
        );
        mouse_event(cdp, session, point, ("mouseMoved", "none", 0, 0)).await?;
        cdp.frames(session).await?;
        ensure!(
            document_loader(cdp, session).await? == loader,
            "document changed"
        );
        let probe = format!("window.__pokeSaveBarClick?.arm({expected_visible})");
        match cdp.eval(session, &probe).await?.as_str() {
            Some("visibility_changed") => return Ok(SaveBarClick::VisibilityChanged),
            Some("ready") => {}
            _ => anyhow::bail!("control unavailable after hover"),
        }
        press_attempted = true;
        let press = mouse_event(cdp, session, point, ("mousePressed", "left", 1, 1)).await;
        // A failed acknowledgement can still leave the mouse button down.
        let release = mouse_event(cdp, session, point, ("mouseReleased", "left", 0, 1)).await;
        press?;
        release?;
        Ok(SaveBarClick::Delivered)
    }
    .await;
    let clicked = cdp
        .eval(session, "window.__pokeSaveBarClick?.finish()")
        .await;
    if press_attempted {
        cdp.settle(session).await?;
    }
    let action = action?;
    let clicked = clicked?;
    if matches!(action, SaveBarClick::Delivered) {
        ensure!(clicked == true, "browser click did not reach the control");
    }
    Ok(action)
}

fn failed(case: &mut Case<'_>, stages: &mut Value, rule: &str, actual: &str, expected: &str) {
    stages["status"] = json!("failed");
    case.push(json!({
        "rule": rule, "severity": "error", "selector": SAVE_BAR,
        "rect": {"x":0,"y":0,"width":0,"height":0},
        "actual": actual, "expected": expected,
        "savebar_transition": true,
    }));
}

async fn transition(
    cdp: &mut Cdp,
    session: &str,
    case: &mut Case<'_>,
    config: &Config,
    dirty: &str,
    revert: &str,
    stages: &mut Value,
) -> Result<()> {
    stages["status"] = json!("incomplete");
    let loader = document_loader(cdp, session).await?;
    let initial = observe(cdp, session, &loader).await?;
    stages["initial"]["status"] = json!(initial);
    if initial == "document_changed" {
        failed(
            case,
            stages,
            "savebar_transition_document_changed",
            "main document changed before the dirty click",
            "keep the original document",
        );
        return Ok(());
    }
    if initial == "visible" {
        failed(
            case,
            stages,
            "savebar_transition_initially_visible",
            "SaveBar is already visible",
            "SaveBar starts hidden or absent",
        );
        return Ok(());
    }

    for (field, selector, stage, expected) in [
        ("savebar_trigger", dirty, "after_trigger", "visible"),
        ("savebar_revert_trigger", revert, "after_revert", "hidden"),
    ] {
        let action = guarded_click(cdp, session, &loader, selector, expected == "hidden").await;
        let observed = match action {
            Ok(SaveBarClick::Delivered) => observe(cdp, session, &loader).await?,
            _ if document_loader(cdp, session).await? != loader => "document_changed",
            Ok(SaveBarClick::VisibilityChanged) => expected,
            Err(_) => anyhow::bail!("{field} did not receive a verified browser click"),
        };
        if matches!(action, Ok(SaveBarClick::VisibilityChanged)) && observed != "document_changed" {
            let (rule, actual, wanted) = if stage == "after_trigger" {
                stages["initial"]["status"] = json!(observed);
                (
                    "savebar_transition_initially_visible",
                    "SaveBar is already visible",
                    "SaveBar starts hidden or absent",
                )
            } else {
                (
                    "savebar_transition_disappeared_before_revert",
                    "SaveBar hid before the revert click",
                    "SaveBar remains visible until the revert click",
                )
            };
            failed(case, stages, rule, actual, wanted);
            return Ok(());
        }

        stages[stage]["status"] = json!(observed);
        if observed == "document_changed" {
            failed(
                case,
                stages,
                "savebar_transition_document_changed",
                "main document changed during the SaveBar action",
                "keep the original document",
            );
            return Ok(());
        }
        if stage == "after_trigger" && observed == "visible" {
            case.inspect(cdp, session, config).await?;
        }
        if observed != expected {
            let (rule, actual, wanted) = if stage == "after_trigger" {
                (
                    "savebar_transition_did_not_appear",
                    "SaveBar is hidden after the dirty click",
                    "SaveBar becomes visible",
                )
            } else {
                (
                    "savebar_transition_did_not_hide",
                    "SaveBar remains visible after the revert click",
                    "SaveBar becomes hidden or absent",
                )
            };
            failed(case, stages, rule, actual, wanted);
            return Ok(());
        }
    }
    stages["status"] = json!("passed");
    Ok(())
}
