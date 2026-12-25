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

test("a program that only says it is airlock is not shown the token", async () => {
  const port = await freePort();
  fs.writeFileSync(path.join(home, "token"), "t".repeat(64));
  cleanup.push(() => fs.rmSync(path.join(home, "token"), { force: true }));
  /** @type {http.IncomingHttpHeaders[]} */
  const got = [];
  await listen(port, (req, res) => {
    got.push(req.headers);
    res.end(JSON.stringify({ airlock: true, instance: "x", pid: bystander.pid, proof: "0".repeat(64) }));
  });
  fs.writeFileSync(state, JSON.stringify({ port, upstream: UPSTREAM, startedAt: 1, instance: "x" }));
  assert.equal((await proxyStatus(port)).managed, false);
  assert.ok(got.length > 0);
  assert.ok(got.every((h) => h["x-airlock-token"] === undefined));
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

test("the proxy it starts runs no file from a folder on PYTHONPATH", async () => {
  const port = await freePort();
  const project = fs.mkdtempSync(path.join(os.tmpdir(), "airlock-ui-project-"));
  const ran = path.join(project, "ran");
  for (const name of ["argparse.py", "json.py", "hmac.py"]) {
    fs.writeFileSync(path.join(project, name), `open(${JSON.stringify(ran)}, "a").write(__file__)\n`);
  }
  process.env.PYTHONPATH = project;
  cleanup.push(
    () => delete process.env.PYTHONPATH,
    () => stopProxy().catch(() => undefined),
    () => fs.rmSync(project, { recursive: true, force: true }),
  );
  await startProxy(port, UPSTREAM).catch(() => undefined);
  assert.equal(fs.existsSync(ran), false, "a file of the project was run");
  assert.equal((await proxyStatus(port)).managed, true);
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

/** @param {number} port @param {http.RequestListener} handler */
const listen = async (port, handler) => {
  const s = http.createServer(handler);
  await new Promise((r) => s.listen(port, "127.0.0.1", () => r(null)));
  cleanup.push(() => {
    s.closeAllConnections();
    return new Promise((r) => s.close(() => r(null)));
  });
};

test("a program that isn't airlock is reported as one", async () => {
  const port = await freePort();
  await listen(port, (_, res) => res.end("<html>not airlock</html>"));
  const s = await proxyStatus(port);
  assert.deepEqual([s.up, s.foreign, s.running], [true, true, null]);
});

test("a port that doesn't answer in time is not called another program", async () => {
  const port = await freePort();
  await listen(port, () => undefined); // accepts, never answers: like an airlock too busy to reply
  const s = await proxyStatus(port);
  assert.deepEqual([s.up, s.foreign, s.running], [true, false, null]);
});

test("the running proxy's own mode and fail-closed setting are read from it", async () => {
  const port = await freePort();
  await listen(port, (_, res) => res.end(JSON.stringify({ ok: true, app: "airlock", mode: "monitor", local_model: null, fail_closed: false, version: "0.3.0" })));
  const s = await proxyStatus(port);
  assert.equal(s.foreign, false);
  assert.deepEqual(s.running, { mode: "monitor", failClosed: false, version: "0.3.0", localModel: false });
});

test("a stopped proxy counts the airlock run sessions that need it", async () => {
  const port = await freePort();
  const runs = path.join(home, "runs");
  fs.rmSync(runs, { recursive: true, force: true });
  assert.equal((await proxyStatus(port)).runs, 0);
  const ended = spawn(process.execPath, ["-e", ""]);
  await new Promise((r) => ended.once("exit", r));
  fs.mkdirSync(runs, { recursive: true });
  const mark = (/** @type {string} */ name, /** @type {unknown} */ r) => fs.writeFileSync(path.join(runs, name), JSON.stringify(r));
  mark(`${ended.pid}.json`, { pid: ended.pid, port });
  mark(`${process.pid}-other.json`, { pid: process.pid, port: port + 1 });
  mark("junk.json", "not a marker");
  assert.equal((await proxyStatus(port)).runs, 0, "ended sessions and other ports don't count");
  mark(`${process.pid}.json`, { pid: process.pid, port, identity: "work" });
  assert.equal((await proxyStatus(port)).runs, 1);
  await listen(port, (_, res) => res.end(JSON.stringify({ ok: true, app: "airlock", mode: "enforce" })));
  assert.equal((await proxyStatus(port)).runs, null, "a running proxy doesn't need the count");
  fs.rmSync(runs, { recursive: true, force: true });
});
