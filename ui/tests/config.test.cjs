// The dashboard must never replace a config file it could not read.
//   npm test
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { beforeEach, test } = require("node:test");
const ts = require("typescript");

// load the server's .ts files directly (--conditions=react-server makes "server-only" a no-op)
// @ts-ignore: a test-only hook
require.extensions[".ts"] = (m, file) =>
  /** @type {any} */ (m)._compile(
    ts.transpileModule(fs.readFileSync(file, "utf8"), {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    }).outputText,
    file,
  );

const home = fs.mkdtempSync(path.join(os.tmpdir(), "airlock-ui-test-"));
process.env.AIRLOCK_HOME = home;
delete process.env.AIRLOCK_CONFIG;
const modulePath = "../src/server/airlock/config.ts";
/** @type {import("../src/server/airlock/config")} */
const { DEFAULTS, readSettings, writeSettings } = require(modulePath);
const file = path.join(home, "config.json");

beforeEach(() => fs.rmSync(file, { force: true }));

const ident = { paths: ["~/acme"], denylist: ["Project Bluefin"], accounts: ["me@acme.example"] };
/** @type {[string, string, RegExp][]} */
const unreadable = [
  ["an identity name the dashboard doesn't allow", JSON.stringify({ default_identity: "my work", identities: { "my work": ident } }), /my work/],
  ["a value out of range", JSON.stringify({ identities: { work: ident }, default_identity: "work", local_model: { timeout: 2 } }), /timeout/],
  ["null identities", JSON.stringify({ identities: null, on_cross_identity: "warn" }), /identities/],
  ["not an object", "[]", /object/],
  ["broken JSON", '{"identities": {', /config\.json/],
];

for (const [name, text, mentions] of unreadable) {
  test(`saving over ${name} is refused and keeps the file`, () => {
    fs.writeFileSync(file, text);
    const r = readSettings();
    assert.match(r.error ?? "", mentions, "the error says what is wrong");
    assert.throws(() => writeSettings({ ...r.settings, desktop_notifications: false }));
    assert.equal(fs.readFileSync(file, "utf8"), text);
  });
}

test("a normal save changes one setting and keeps everything else", () => {
  const before = { default_identity: "work", identities: { work: ident }, rehydrate_tools: ["Read"], local_model: { allow_remote: false } };
  fs.writeFileSync(file, JSON.stringify(before));
  const r = readSettings();
  assert.equal(r.error, null);
  writeSettings({ ...r.settings, desktop_notifications: false });
  const after = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.deepEqual(after.identities, before.identities);
  assert.deepEqual(after.rehydrate_tools, ["Read"]);
  assert.equal(after.local_model.allow_remote, false);
  assert.equal(after.desktop_notifications, false);
});

test("the first save works when there is no config file yet", () => {
  assert.equal(readSettings().error, null);
  writeSettings(/** @type {any} */ (DEFAULTS));
  assert.equal(JSON.parse(fs.readFileSync(file, "utf8")).default_identity, "personal");
});
