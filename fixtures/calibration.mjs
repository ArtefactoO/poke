// POKE_BIN=/path/to/poke POKE_CHROME=/path/to/chrome node fixtures/calibration.mjs <new-report-dir>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const { POKE_BIN, POKE_CHROME } = process.env;
const output = process.argv[2];
assert(POKE_BIN && POKE_CHROME && output, "Set POKE_BIN, POKE_CHROME and a new report directory");
const out = resolve(output);
mkdirSync(out);
const fixtures = fileURLToPath(new URL(".", import.meta.url));

const matrix = ["1440x900/dark", "1440x900/light", "360x800/dark", "360x800/light"];
const layoutRules = [
  "css_layer_cascade", "drawer_overflow_x", "multi_surface", "pointer_only_interactive",
  "savebar_clearance", "silent_truncation", "toolbar_shift",
];
const desktopRules = ["drawer_width_mismatch", "header_misaligned", "toolbar_wrap_or_height"];
const keyboardRules = ["invisible_tab_stop", "surface_focus_trap"];
const chaosRules = [
  "chaos_401_data_leak", "chaos_503_stale_rows", "chaos_duplicate_toast",
  "chaos_focus_lost_resize", "chaos_layout_shift", "chaos_mutate_500_false_success",
  "chaos_stale_response_race", "chaos_touch_leak",
];
const incomplete = ["route_error", "route_timeout", "setup_error", "chaos_unverified"];

let interrupted = false;
process.on("SIGTERM", () => {
  // Let the active poke process finish and clean up its own Chromium process group.
  interrupted = true;
  process.exitCode = 143;
});

const server = spawn(process.execPath, [join(fixtures, "server.mjs")], {
  env: { ...process.env, POKE_FIXTURE_PORT: "0" },
  stdio: ["ignore", "pipe", "inherit"],
});
const stopped = new Promise(resolve => server.once("close", resolve));
const results = [];
try {
  await once(server, "spawn");
  const lines = createInterface({ input: server.stdout });
  let baseUrl;
  try {
    const [line] = await Promise.race([
      once(lines, "line", { signal: AbortSignal.timeout(5000) }),
      stopped.then(() => ["Fixture server exited before announcing its port"]),
    ]);
    baseUrl = line.match(/^Fixture server listening on (http:\/\/127\.0\.0\.1:[1-9]\d*)$/)?.[1];
    assert(baseUrl, line);
  } finally {
    lines.close();
  }

  for (const mode of ["layout", "run"]) {
    for (const fixture of ["clean", "buggy"]) {
      if (interrupted) break;
      const dir = join(out, `${fixture}-${mode}`);
      const child = spawn(resolve(POKE_BIN), [
        mode, "--chrome", resolve(POKE_CHROME), "--base-url", baseUrl, "--out", dir,
        "--config", join(fixtures, `${fixture}.poke.toml`),
      ], { stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      let spawnError;
      child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
      child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
      child.once("error", error => { spawnError = error; });
      const [status, signal] = await new Promise(resolve => {
        child.once("close", (code, signal) => resolve([code, signal]));
      });
      writeFileSync(`${dir}.log`, stdout + stderr + (spawnError ?? ""));
      writeFileSync(`${dir}.exit`, `${spawnError ? "spawn failed" : status ?? signal}\n`);
      if (spawnError) throw spawnError;
      results.push({ fixture, mode, dir, status });
    }
  }
} finally {
  server.kill();
  await stopped;
}

for (const { fixture, mode, dir, status } of results) {
  if (interrupted) break;
  const clean = fixture === "clean";
  assert.equal(status, clean ? 0 : 1, `Unexpected exit from ${dir}. See ${dir}.log`);
  const { summary, pages, findings, timing_ms } = JSON.parse(readFileSync(join(dir, "report.json")));
  const rules = new Set(findings.map(({ rule }) => rule));
  assert.deepEqual(pages.map(page => `${page.viewport}/${page.theme}`).sort(), matrix, dir);
  assert(pages.every(page => page.route_id === fixture && page.path === `/${fixture}`), dir);
  assert.equal(summary.pages_checked, matrix.length, dir);
  assert.equal(summary.suppressed, 0, dir);
  for (const rule of incomplete) assert(!rules.has(rule), `${dir}: ${rule}`);
  assert.equal(timing_ms.chaos > 0, mode === "run", dir);
  if (clean) {
    assert.equal(summary.coverage.unique_screens, matrix.length, dir);
    assert.equal(summary.errors, 0, dir);
    assert.equal(summary.warnings, 0, dir);
    assert.deepEqual(findings, [], dir);
    assert(pages.every(({ metrics }) => metrics.page_errors === 0 && metrics.axe_violations === 0), dir);
  } else {
    for (const screen of matrix) {
      const expected = [...layoutRules];
      expected.push(...(screen.startsWith("1440x900/") ? desktopRules : ["page_overflow_x"]));
      // The keyboard scenario and the separate chaos pass start at desktop/dark.
      if (screen === "1440x900/dark") {
        expected.push(...keyboardRules);
        if (mode === "run") expected.push(...chaosRules);
      }
      const screenRules = new Set(findings.filter(f =>
        f.route_id === fixture && `${f.viewport}/${f.theme}` === screen).map(f => f.rule));
      for (const rule of expected) assert(screenRules.has(rule), `${dir}: ${screen} missing ${rule}`);
    }
  }
  console.log(`${fixture} ${mode}: exit ${status}, ${summary.errors} errors, ${summary.warnings} warnings`);
}
