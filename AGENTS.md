# AGENTS.md

Start with [docs/CODEMAP.md](docs/CODEMAP.md) for the module graph and exported symbols, [README.md](README.md) for usage, and [docs/CONTRACT.md](docs/CONTRACT.md) for the CLI and report schema.

## Core invariants

- **Zero runtime dependencies:** `poke` is a standalone Rust CLI talking directly to Chromium over CDP (`tokio` + `tokio-tungstenite`). Do not add Node.js or Playwright runtime dependencies.
- **Embedded inspectors:** `inspectors/layout.js`, `inspectors/chaos.js`, and `inspectors/axe.min.js` are embedded via `include_str!` in `src/cdp.rs`. Keep built-in behavior free of application-specific selectors, paths, or service names. Project-provided `extra_inspectors` run only in `layout` and `run`.
- **Strict secret redaction:** Setup `local_storage`/`cookies`, API `Authorization`/`Cookie` tokens, nested JSON values, and equivalent percent/form encodings must never leak into JSON/HTML reports, screenshots, GitHub annotations, or GitLab Code Quality outputs, while preserving schema keys (`rule`, `severity`, `status`).
- **Safety gates:** `explore` must stay strictly read-only and same-origin (no external requests, no popup mutations). `api` write probes require both `--allow-writes` and `safe_for_fuzz = true`. `recon` must never request Kubernetes `Secret` objects from a cluster. File and Helm modes must discard annotations and secret payloads, and exclude Helm overrides from diagnostics and reports.
- **Fatal exit semantics:** Incomplete runs (`route_error`, `route_timeout`, browser crash, zero checked pages) always return exit code `2` and cannot be waived into exit `0`.

## Anti-duplication and hygiene

- Before adding a helper, redaction utility, parser routine, or CI formatter, check [docs/CODEMAP.md](docs/CODEMAP.md) and reuse existing code.
- Keep justified inline `// sec-ok:` and `// arch-ok:` markers intact unless the underlying code changes.
- See [src/AGENTS.md](src/AGENTS.md) for subsystem boundaries inside `src/`.

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
POKE_TEST_CHROME=/path/to/chrome cargo test --test browser_regressions -- --ignored --test-threads=2
./scripts/peek sync
./scripts/peek check
```
