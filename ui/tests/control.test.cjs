// Stop must only ever end the proxy this dashboard started, never another program.
//   npm test
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { afterEach, beforeEach, test } = require("node:test");
const ts = require("typescript");

// @ts-ignore: a test-only hook, see config.test.cjs
require.extensions[".ts"] = (m, file) =>
  /** @type {any} */ (m)._compile(
    ts.transpileModule(fs.readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    }).outputText,
    file,
  );

const home = fs.mkdtempSync(path.join(os.tmpdir(), "airlock-ui-stop-"));
process.env.AIRLOCK_HOME = home;
process.env.AIRLOCK_ROOT = path.resolve(__dirname, "..", "..");
delete process.env.AIRLOCK_CONFIG;
fs.writeFileSync(path.join(home, "config.json"), JSON.stringify({ local_model: { enabled: false }, desktop_notifications: false }));
const modulePath = "../src/server/airlock/control.ts";
/** @type {import("../src/server/airlock/control")} */
const { portOpen, proxyStatus, startProxy, stopProxy } = require(modulePath);
const state = path.join(home, "ui-proxy.json");
const UPSTREAM = "http://127.0.0.1:9";

/** @returns {Promise<number>} */
const freePort = () =>
  new Promise((resolve) => {
    const s = http.createServer().listen(0, "127.0.0.1", () => {
      const { port } = /** @type {import("node:net").AddressInfo} */ (s.address());
      s.close(() => resolve(port));
    });
  });
const wait = (/** @type {number} */ ms) => new Promise((r) => setTimeout(r, ms));

/** @type {import("node:child_process").ChildProcess} */
let bystander;
/** @type {(() => unknown)[]} */
let cleanup = [];
beforeEach(() => {
  fs.rmSync(state, { force: true });
  bystander = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
});
afterEach(async () => {
  bystander.kill();
  for (const f of cleanup) await f();
  cleanup = [];
});
const survives = async () => {
  await wait(700);
  assert.equal(bystander.exitCode ?? bystander.signalCode, null, "another program was killed");
};

test("the proxy is gone and its process id now belongs to another program", async () => {
  const port = await freePort();
  fs.writeFileSync(state, JSON.stringify({ pid: bystander.pid, port, upstream: UPSTREAM, startedAt: 1, instance: "x" }));
  assert.equal((await proxyStatus(port)).managed, false);
  assert.equal((await stopProxy()).up, false);
  await survives();
});

test("another program also took the port", async () => {
  const port = await freePort();
  const other = http.createServer((_, res) => res.end('{"airlock": true, "instance": "y", "pid": ' + bystander.pid + "}"));
  await new Promise((r) => other.listen(port, "127.0.0.1", () => r(null)));
  cleanup.push(() => other.close());
  fs.writeFileSync(state, JSON.stringify({ pid: bystander.pid, port, upstream: UPSTREAM, startedAt: 1, instance: "x" }));
  assert.equal((await proxyStatus(port)).managed, false);
  await assert.rejects(stopProxy(), /terminal/);
  await survives();
});

test("start and stop the real proxy, whatever process id was saved", async () => {
  const port = await freePort();
  cleanup.push(() => stopProxy().catch(() => undefined));
  const started = await startProxy(port, UPSTREAM);
  assert.deepEqual([started.up, started.managed, started.upstream], [true, true, UPSTREAM]);
  fs.writeFileSync(state, JSON.stringify({ ...JSON.parse(fs.readFileSync(state, "utf8")), pid: bystander.pid }));
  const stopped = await stopProxy();
  assert.deepEqual([stopped.up, stopped.managed], [false, false]);
  assert.equal(await portOpen(port), false);
  await survives();
  assert.equal((await startProxy(port, UPSTREAM)).managed, true, "it can be started again");
  await stopProxy();
});

test("a proxy started from a terminal is not stopped", async () => {
  const port = await freePort();
  await startProxy(port, UPSTREAM);
  const saved = fs.readFileSync(state, "utf8");
  cleanup.push(async () => {
    fs.writeFileSync(state, saved);
    await stopProxy();
  });
  fs.writeFileSync(state, JSON.stringify({ ...JSON.parse(saved), pid: bystander.pid, instance: "an earlier one" }));
  assert.deepEqual([(await proxyStatus(port)).up, (await proxyStatus(port)).managed], [true, false]);
  await assert.rejects(stopProxy(), /terminal/);
  assert.equal(await portOpen(port), true);
  await survives();
});
