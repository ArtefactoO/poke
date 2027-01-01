# src/AGENTS.md

Subsystem layout for the `poke` binary. Check [../docs/CODEMAP.md](../docs/CODEMAP.md) before adding new modules or helpers.

## Module boundaries

- **Browser & CDP core:** `src/browser.rs` (Chromium discovery/lifecycle), `src/cdp.rs` (CDP transport, network/SSE/bundle accounting, embedded `inspectors/`), `src/setup.rs` (onboarding setup and pre-screenshot masking).
- **UI audits & artifacts:** `src/audit.rs` (`layout`, `chaos`, `run`, `explore`), `src/map.rs` (`UIMAP.md`, `uimap.json`, `uimap.svg`, `init`), `src/baseline.rs` (baseline export and regression diff), `src/output.rs` (`sheet.html`, visual/DOM `diff`).
- **Static & backend checks (Chromium-free):** `src/contract.rs`, `src/contract/go.rs`, `src/contract/ts.rs` (OpenAPI/Go/TS mock/`ApiReference`/`uimap` comparison), `src/api.rs` (HTTP RBAC/header/cookie audits), `src/recon.rs` (read-only Kubernetes manifests and cluster checks), `src/backend.rs` (shared finding formatting).
- **Cross-cutting:** `src/config.rs` (TOML schema, `[[ignore]]` waivers, recursive/percent-aware `Redactions`), `src/adoption.rs` (GitHub annotations and GitLab Code Quality output), `src/doctor.rs` (`doctor` environment and config checks).

## Rules

- Use the common layout finding pipeline for local inspectors and preserve their rule identity in baselines. Invalid inspector output produces an error finding.
- Merge external JSON routes into the backend set using the common path normalizer. Rendered Helm output uses the same restricted parser as YAML/JSON manifests.

- Keep `src/config.rs` independent of command runners and `src/contract/**` free of Chromium/CDP imports.
- Every new rule, waiver edge case, redaction path, or Go/TS parser pattern requires a regression test in `src/` unit tests, `tests/backend_regressions.rs`, or `tests/browser_regressions.rs`.
