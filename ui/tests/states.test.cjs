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
const { failClosedHint, modelState, proxyLook, proxyNote, requestOutcome } = require(modulePath);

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
  const off = modelState({ ...base, enabled: false, up: false });
  assert.equal(off.state, "Off");
  assert.equal(off.tone, "warn");
  assert.match(off.short, /names not looked for/);
  assert.match(off.note, /names, addresses and personal details aren't looked for/);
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

test("monitor mode: the model's state doesn't claim requests are refused", () => {
  const s = modelState({ ...base, up: false, failClosed: true, monitor: true });
  assert.doesNotMatch(s.note, /refused/);
  assert.match(s.note, /unchanged/);
});

test("proxy notes for monitor mode and a port held by another program", () => {
  const p = { up: true, managed: false, canStart: true, root: "/r", port: 8787 };
  assert.match(proxyNote({ ...p, mode: "monitor" }, ""), /go out unchanged/);
  assert.match(proxyNote({ ...p, foreign: true }, ""), /isn't airlock.*8787/);
});

test("a stopped proxy is red only when an airlock run session needs it", () => {
  const down = { up: false, managed: false, canStart: true, root: "/r", port: 8787 };
  assert.deepEqual(proxyLook({ ...down, runs: 0 }), { tone: "idle", label: "Off" });
  assert.match(proxyNote({ ...down, runs: 0 }, ""), /No airlock run session is open/);
  assert.deepEqual(proxyLook({ ...down, runs: 2 }), { tone: "danger", label: "Stopped" });
  assert.match(proxyNote({ ...down, runs: 2 }, ""), /2 airlock run sessions need it/);
  assert.match(proxyNote({ ...down, runs: 1 }, ""), /1 airlock run session needs it/);
  // sessions unknown: warn as before
  assert.equal(proxyLook({ ...down, runs: null }).tone, "danger");
  assert.match(proxyNote(down, ""), /can't reach Anthropic/);
  assert.deepEqual(proxyLook({ ...down, up: true, mode: "monitor" }), { tone: "warn", label: "Monitoring" });
  assert.deepEqual(proxyLook({ ...down, up: true, foreign: true }), { tone: "warn", label: "Port in use" });
});

test("request outcome labels", () => {
  const r = { blocked: null, monitor: false, wouldBlock: null, localModel: true, localModelStatus: "ok" };
  assert.deepEqual(requestOutcome(r), { label: "Sent", tone: "ok", sentAs: "Sent as", checkedBy: "Rules and the local model" });
  assert.equal(requestOutcome({ ...r, blocked: "airlock blocked this request" }).label, "Blocked");
  const watched = requestOutcome({ ...r, monitor: true, wouldBlock: "it carries work context" });
  assert.equal(watched.label, "Would block");
  assert.equal(watched.sentAs, "Would have been sent as");
  assert.equal(requestOutcome({ ...r, monitor: true }).label, "Sent unchanged");
  assert.match(requestOutcome({ ...r, localModel: false, localModelStatus: "failed" }).checkedBy, /failed/);
  assert.match(requestOutcome({ ...r, localModel: false, localModelStatus: "unsure" }).checkedBy, /unsure/);
  // entries from before local_model_status existed
  assert.equal(requestOutcome({ ...r, localModelStatus: null }).checkedBy, "Rules and the local model");
});

test("fail closed: an unsure answer is only said to be refused when the config refuses it", () => {
  assert.match(failClosedHint("allow"), /isn't sure, the request is still sent/);
  assert.doesNotMatch(failClosedHint("allow"), /unsure, refuse/);
  assert.match(failClosedHint("block"), /isn't sure, the request is always refused/);
});
