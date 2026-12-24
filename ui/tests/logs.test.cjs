// The Proxy log page must show the log of `airlock run` sessions, not only of proxies started here.
//   npm test
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { beforeEach, test } = require("node:test");
const ts = require("typescript");

// @ts-ignore: a test-only hook, see config.test.cjs
require.extensions[".ts"] = (m, file) =>
  /** @type {any} */ (m)._compile(
    ts.transpileModule(fs.readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    }).outputText,
    file,
  );

const home = fs.mkdtempSync(path.join(os.tmpdir(), "airlock-ui-logs-"));
process.env.AIRLOCK_HOME = home;
const modulePath = "../src/server/airlock/control.ts";
/** @type {import("../src/server/airlock/control")} */
const { proxyLogs } = require(modulePath);
const run = path.join(home, "serve.log");
const here = path.join(home, "ui-proxy.log");

/** @param {string} file @param {string} text @param {number} minutesAgo */
const write = (file, text, minutesAgo) => {
  fs.writeFileSync(file, text);
  const at = Date.now() / 1000 - minutesAgo * 60;
  fs.utimesSync(file, at, at);
};
beforeEach(() => [run, here].forEach((f) => fs.rmSync(f, { force: true })));

test("no log yet", () => {
  assert.deepEqual(proxyLogs(), { source: "dashboard", sources: [], lines: [] });
  assert.deepEqual(proxyLogs("run").lines, []);
});

test("an airlock run session's log is shown", () => {
  write(run, "airlock: listening\nairlock: [work] masked 2\n", 0);
  assert.deepEqual(proxyLogs(), { source: "run", sources: ["run"], lines: ["airlock: listening", "airlock: [work] masked 2"] });
});

test("with both, the last one written to is shown, and either can be picked", () => {
  write(run, "from run\n", 5);
  write(here, "from here\n", 1);
  assert.deepEqual(proxyLogs(), { source: "dashboard", sources: ["dashboard", "run"], lines: ["from here"] });
  assert.deepEqual(proxyLogs("run").lines, ["from run"]);
  write(run, "from run\n", 0);
  assert.equal(proxyLogs().source, "run");
});

test("a long log shows its newest whole lines, without colour codes", () => {
  // é is two bytes: the cut falls inside a line and may fall inside a character
  const lines = Array.from({ length: 5000 }, (_, i) => `line ${i} é ${"é".repeat(i % 7)}`);
  write(run, lines.join("\r\n") + "\r\n\x1b[1;33mlast\x1b[0m\r\n", 0);
  const got = proxyLogs("run", 100_000).lines;
  assert.equal(got.at(-1), "last");
  assert.ok(got.length > 1000 && got.length < 5000, String(got.length));
  assert.deepEqual(got.slice(0, -1), lines.slice(-(got.length - 1)));
  assert.equal(proxyLogs("run", 3).lines.length, 3);
});
