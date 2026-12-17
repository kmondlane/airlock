// What the dashboard says about the proxy and the local model must match the real policy.
//   npm test
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { test } = require("node:test");
const ts = require("typescript");

// @ts-ignore: a test-only hook
require.extensions[".ts"] = (m, file) =>
  /** @type {any} */ (m)._compile(
    ts.transpileModule(fs.readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    }).outputText,
    file,
  );

const modulePath = "../src/app/_components/states.ts";
/** @type {import("../src/app/_components/states")} */
const { modelState, proxyNote } = require(modulePath);

const base = {
  enabled: true,
  up: true,
  hasModel: true,
  loaded: false,
  model: "qwen2.5:3b",
  base: "http://127.0.0.1:11434",
  failClosed: true,
};

test("model down: says requests are refused only when the policy fails closed", () => {
  const closed = modelState({ ...base, up: false, failClosed: true });
  assert.equal(closed.state, "Unreachable");
  assert.match(closed.note, /every request is refused/);
  assert.equal(closed.command, "ollama serve");

  const open = modelState({ ...base, up: false, failClosed: false });
  assert.doesNotMatch(open.note, /refused/);
  assert.match(open.note, /rules only/);
});

test("model not downloaded: offers the pull command and says what happens meanwhile", () => {
  const s = modelState({ ...base, hasModel: false });
  assert.equal(s.command, "ollama pull qwen2.5:3b");
  assert.match(s.note, /refused/);
  assert.doesNotMatch(modelState({ ...base, hasModel: false, failClosed: false }).note, /refused/);
});

test("model off, loaded and ready", () => {
  assert.equal(modelState({ ...base, enabled: false, up: false }).state, "Off");
  assert.equal(modelState({ ...base, loaded: true }).tone, "ok");
  assert.equal(modelState(base).state, "Ready");
  assert.equal(modelState(base).command, null);
});

test("proxy that can't be started says why and what to set", () => {
  const note = proxyNote({ up: false, managed: false, canStart: false, root: "/somewhere" }, "");
  assert.match(note, /no airlock package at \/somewhere/);
  assert.match(note, /AIRLOCK_ROOT/);
});

test("proxy started elsewhere points to its own terminal", () => {
  assert.match(proxyNote({ up: true, managed: false, canStart: true, root: "/r" }, ""), /own terminal/);
  assert.equal(proxyNote({ up: true, managed: true, canStart: true, root: "/r" }, "2m ago"), "Started from this dashboard 2m ago.");
});
