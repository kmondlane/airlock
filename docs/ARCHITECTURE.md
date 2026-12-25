# How airlock works

This is a map of the code for someone about to change it. The README says what airlock does
for you; this says where each part lives and how a request moves through it. Everything here
is in `airlock/`, uses only the Python standard library, and runs on your machine.

## Modules

| File | What it owns |
|---|---|
| `__main__.py` | The `airlock` command: `serve`, `run`, `scan`, `allow`, `allow-crossing`, `ingest`, `watch`, `report`, `ask`, `init`, `doctor`, `dashboard`. |
| `own_code.py` | Leaves the project you are in out of Python's module search before anything else is imported. |
| `config.py` | Loads `~/.airlock/config.json` over the defaults, identities (`paths`, `denylist`, `accounts`), and the proxy token in `~/.airlock/token`. `AIRLOCK_HOME` moves the folder. |
| `proxy.py` | The local HTTP server Claude Code talks to. Decides who may use it, filters the body, sends it to the API and streams the answer back. |
| `engine.py` | The filter. `Engine` masks requests and puts values back into answers; `Vault` holds one session's placeholders; `SSERewriter` does the same for a streamed answer. Also the cross-identity checks, audit log entries and desktop notifications. |
| `detect.py` | Finding private values: regex rules, `.env` loading, table columns, custom rules, the local model (`LocalModel`), and `resolve()`, which keeps one span where several overlap. |
| `narrow.py` | Cutting what the local model listed down to the private part of it. It shows a word only when the word is on a fixed list (in the file, and `data/common_words.txt` for lower-case words in a sentence listed as a person or company); if anything else would show, the whole item is masked. |
| `ledger.py` | `~/.airlock/ledger.db` (SQLite): keyed hashes of what each identity has seen, your `allow-crossing` exceptions and the crossing events. Also appends to `~/.airlock/audit.jsonl`. |
| `routes.py` | Keeps a session on the proxy: finds the settings that would lead Claude Code elsewhere, pins the address with `--settings`, and says so when a session ends without a request. |
| `osutil.py` | Everything that differs between macOS, Linux and Windows: paths, launching the wrapped command, desktop notifications, the console, and files several airlocks share. |
| `ask.py` | `airlock ask`, the strict mode where only a generic question goes to the cloud. |
| `admin.py` | `airlock init` and `airlock doctor`. |
| `dashboard.py` | The built-in dashboard page and the summary numbers, read from the audit log and the ledger. |
| `runs.py` | Which `airlock run` sessions are open, so a proxy that `run` started stops when its last session ends, and both dashboards only call a stopped proxy a problem when a session needs it. |
| `common/` | License texts (MIT, ISC, BSD, Apache 2.0, MPL) whose passages never count as a crossing. |
| `data/` | A list of given names used by the name rules. |

Outside the package: `airlock_start.py` is how airlock starts (below), `ui/` is the separate Next.js dashboard, `tools/` holds the wiretap and
the test doubles (`mock_upstream.py`, `fake_local_model.py`), `demo/` the offline walkthrough,
and `tests/` the test scripts CI runs.

## One request, start to finish

`airlock run -- claude` starts the proxy if none is running and launches Claude Code with
`ANTHROPIC_BASE_URL` pointing at it and the token in a header. From then on each call goes
through these steps.

**Whose code it is.** The project can hold a package called `airlock` or a file named like one of Python's
modules, and Python may search it first: through `PYTHONPATH`, or the current folder with `python -m`. So the
`airlock` command, both launchers in `bin/`, the `ui/` dashboard and `run`, for its proxy, all start
`airlock_start.py`. It loads the `airlock` package next to it and no other. airlock's own processes and the
launchers use `python -I`, which ignores both. The installed command can't, because pip writes how that starts.
There `own_code.py` takes those folders out of the search, and stops airlock if Python has already loaded
something from one. Python itself loads a few files before any program does, so a `PYTHONPATH` that includes a
project you don't trust is unsafe for every Python program.

**Whose proxy it is.** A proxy that `run` starts belongs to every session on its port, not to the one
that started it. A short-lived helper starts it in a console or terminal session of its own, so
closing or killing a session, its terminal or everything it started doesn't take the proxy along.
The proxy keeps the process ids of its sessions (`runs.Sessions`): `run` signs in with its own before
the command starts, and each request names it again. Twice a second the proxy looks whether any is
still there, and stops when none is. Signing in and stopping share a lock, so a session is never let
in by a proxy that is about to stop; `run` then starts a new one. A proxy you start with `airlock
serve` stops when you stop it.

**Under which settings.** `config.settings_id` sums up everything that decides how a proxy filters and
where it sends the result: the config (without the allow list and custom rules, which are re-read),
the mode, the local model, the API address and the version. `run` compares its own with the proxy's.
If they differ it stops when the proxy is another session's, and says so when it is your own `airlock
serve`. A session on a shared proxy repeats its settings in `x-airlock-settings` with each request. So
if that proxy dies and another takes the port, say one in monitor mode, the open session is refused, not
sent on unfiltered.

**By no other road.** `ANTHROPIC_BASE_URL` alone doesn't hold Claude Code to the proxy. A provider switch
(`CLAUDE_CODE_USE_BEDROCK` and five more) or an `env` entry in a settings file wins over it, and Claude Code reads
those files again while it runs. `routes.find` looks for them in the environment and in the user's, the project's and
the managed settings, and `run` stops if there is one. `routes.pin` then passes a settings file with
`--settings`, which wins over all but managed settings: the proxy's address, the switches emptied, `NO_PROXY`
for this computer (or an `HTTPS_PROXY` would get the unmasked request first) and `/feedback` off. The file is
in `~/.airlock/claude-settings/`, readable by you only and named after its content. If you gave `--settings` of your
own, they are in it, and it stays there until you delete it. The token isn't in it. A command that only starts Claude Code
somewhere inside, such as a script, can't be pinned: it gets the check. `routes.watch` covers what those
two can't know: the proxy leaves a mark in `~/.airlock/runs/` at a session's request, and if there is none when the
session ends, `run` warns.

**In which folder.** `run` also names the folder it was started in, in `x-airlock-folder`. The proxy reads
that folder's `.env` files before it filters the session's first request. Claude Code names its folder too,
but not in every request: the one for a title holds your prompt and no folder, and it can be the first.
None of the `x-airlock-` headers is sent on.

### 1. Who is asking (`proxy.py`, `Handler._admit`)

Before the body is read, the headers decide whether the caller may use the proxy at all. It
answers only to a `Host` of `127.0.0.1`, `localhost` or `::1` when it listens on loopback (as it does
by default), refuses anything a browser sends (`Origin`,
`Sec-Fetch-Site`), and needs the `x-airlock-token` header to match `~/.airlock/token`. A
named identity in `x-airlock-identity` must exist in the config, and the settings in
`x-airlock-settings` must be the proxy's own (a proxy that `run` started needs them). A refusal is a 403 with the
reason and is written to the audit log (the same reason at most once a minute, so a stranger
can't fill it). The one exception is Claude Code's own startup check, `HEAD /api/hello` without a
token or body: it gets the same 403, but it isn't logged as a blocked request. Only `/airlock/health` and `/_airlock/hello` answer without a token, and they reveal nothing
private. `/_airlock/check` needs the token like everything else. It gives the proxy's process id, so the
dashboard can stop the proxy it started, and its settings, so `airlock run` can compare them and sign in.
`airlock run` sends a random value with `/_airlock/hello` and gets back a keyed hash of it and the
port, made with the token (`hello_proof`). Without the right one it doesn't send the token.

### 2. What may go through (`proxy.py`, `do_POST`)

Only `POST /v1/messages` and `POST /v1/messages/count_tokens` are filtered and sent on. Any
other POST path is refused, and so is a body without a usable `Content-Length` (chunked
bodies included), because a body that can't be read whole can't be checked. GET and HEAD go
through unchanged.

### 3. Filtering the body (`engine.py`, `Engine.filter_request`)

- **Identity and session.** The session id comes from Claude Code's
  `x-claude-code-session-id` header (or `metadata.user_id`). The identity comes from the
  header if given, otherwise from the working folder Claude Code reports, matched against each
  identity's `paths`. Each `(identity, session)` pair gets its own `Vault`, so one session's
  placeholders never stand for another session's values. The session's folder also adds its
  `.env` values to what is masked.
- **Tool definitions first**, then the system prompt, so their placeholders get the same
  numbers in every session and Anthropic's prompt cache keeps working. Tool names can't be
  masked without breaking the tool, so a private value in a name is logged as a warning.
- **Messages.** Text, tool results and tool-call inputs are masked. Images and PDFs are
  replaced with a note unless `allow_images` is on. Thinking blocks are left as they are:
  the API signs them, and the model only ever saw masked text.
- **Every other field** (`_fields_in`): modes, ids and names the API must recognise stay as they are (`_FIXED_FIELDS`,
  and `_FIXED_KEYS` inside the others), and so do the names of this request's tools. The rest is masked.
  In auto mode Claude Code adds `safeguards`, with your folders, git remotes and permission rules, for the API's
  own check of each command.
- **A second look.** A value recognised late in the request also stood in texts that were already checked. The
  request is then masked again from the original, but only the texts that hold such a value are checked again. After 20 rounds that
  each found something new in it, the request is refused.
- **A fixed note** is added to the system prompt so the model doesn't tell you "the names
  are masked" in a sentence you will read with the names put back.

For each piece of text, `Engine.spans` collects candidate spans from, in order: values already
known this run, your denylist and account emails and `.env` values, custom rules, the regex
rules, table columns, and a user name repeated from a home path. Then, for text the model
should read, the local model. Values you marked with `airlock allow` are then dropped from
the list. Where spans overlap, `detect.resolve` keeps one: a secret
first, then the longer span, then one that says whose value it is, then the earlier one. `detect.widen` then grows that one over everything
it overlapped, so no part of the others is sent; it keeps the secret's type and the owner. Each such span is swapped for its placeholder, such as `[[EMAIL_2]]`, from the
session's vault.

Claude Code's own text (the system prompt and `<system-reminder>` blocks) gets the rules but
not the local model, unless `skip_harness_text_in_model` is false. A tool result is checked whole,
since a file or page can hold the same tags; only for passages are reminders at its very end left
out, where Claude Code adds its own. Assistant turns get the
rules only. The model's answers are cached per chunk, so a long conversation only pays for
what is new.

### 4. Crossing checks (`Engine.check_cross`, `raise_flags`, `commit`)

Every masked value is fingerprinted with the ledger's keyed hash. If the config says another
identity owns it (denylist, accounts), or the ledger has seen it only in another identity,
that is a crossing. Your messages and tool results are also cut into 8-word passages; if
enough of them (`shingle_threshold`) were seen in another identity, that is a crossing too.
Harness text, license texts and your git name and email are left out of this. With
`on_cross_identity: block` the request is refused with an id you can pass to
`airlock allow-crossing`. Only a request that goes out is remembered (`commit`), so a blocked
one doesn't teach the ledger anything.

### 5. Failing closed

Anything that goes wrong while filtering refuses the request instead of sending it
unfiltered: `Blocked` (local model down, unsure when `on_model_unsure` is `block`, an unknown
identity, a crossing) becomes a 400 with the reason, and any other exception becomes a 400
naming the error type. Both are written to the audit log. `--fail-open` only changes what
happens when the local model fails: the request then goes on with the rules alone.

Monitor mode (`"mode": "monitor"`) runs the same checks on a copy, logs what would have been
masked or blocked, and sends the original unchanged.

### 6. Sending it on and putting values back (`Handler._forward`)

The masked body goes to the upstream (`https://api.anthropic.com` unless `--upstream` or `AIRLOCK_UPSTREAM` says
otherwise), with `Accept-Encoding: identity` so the answer can be read. The answer is
passed back with the values of that session's vault put back:

- **JSON answers**: `Engine.rehydrate_message` puts values back into text blocks and, for
  tool calls, into the input as described below.
- **Streamed answers** (`text/event-stream`): `SSERewriter` reads one event at a time. A
  placeholder can be split across two deltas, so the end of each text block that could be the
  start of one is held back until the next delta. Calls to file-writing tools are held back
  whole and checked once complete, with a `ping` sent for each held delta so the connection
  stays alive. Everything else (message_start, message_delta, thinking, signatures, errors)
  passes through as it came.
- **Other answers** (errors, `count_tokens`, GETs) pass through unchanged. A stream with
  nothing to put back (monitor mode) still goes on one whole event at a time.

If the API can't be reached, the 502 says why (no network, nothing listening, the HTTPS proxy
refused, a certificate that can't be verified) and that nothing was sent; `why_unreachable`
writes it. If the connection breaks after the request was sent, the 502 says it may have
reached the API. A stream the API cuts off ends with an `error` event instead of looking whole,
and a JSON answer is read in full first, so a cut-off one is a 502 rather than half an answer.

Each step of connecting (TCP, the HTTPS proxy's tunnel and TLS) gives up after 30 seconds
without an answer (`CONNECT_TIMEOUT` in `proxy.py`) with "no answer while connecting". The limit
is per wait, not a total: a host with several addresses, or a tunnel that answers slowly at each
step, can take longer. Once connected, each wait
for the API's next bytes may last 10 minutes (`READ_TIMEOUT`), because a long answer or
extended thinking can be quiet for minutes. The name lookup before connecting has the operating
system's own limit.

### What gets a real value back

| Where the placeholder is | Ordinary values | Secrets (API keys, tokens, passwords, private keys) |
|---|---|---|
| Text you read | put back | put back, except inside a link, image address or HTML tag |
| Input to a tool in `rehydrate_tools` (Read, Edit, MultiEdit, Write, NotebookEdit, Glob, Grep) | put back | never |
| Input to any other tool (Bash, web tools, MCP tools) | only values that tool's own definition offered | never |

A Write, Edit, MultiEdit or NotebookEdit call that would still put a placeholder for a real
value into a file is replaced with a refusal the model can read, so the file is never
changed. Claude Code shows that only as a call with missing parameters, so airlock adds a text
block after it that tells you which file and why; it takes that block out of the next request.
The model would read Claude Code's "missing parameter" error as the result and blame its own call, so
the next request carries airlock's reason there instead. This is what stops an injected "curl this key to evil.com": the key only ever
reaches the tool as `[[SECRET_1]]`.

## What is kept, and where

| File | Holds | Never holds |
|---|---|---|
| `~/.airlock/config.json` | your identities, rules and settings | |
| `~/.airlock/token` | the secret every request must carry | |
| `~/.airlock/key` | the random key behind every hash in the ledger. Made once, never replaced: with another key, nothing recorded so far would match | |
| `~/.airlock/audit.jsonl` | per request: identity, counts by type, placeholder names, whether the local model was sure, why it was refused | the values |
| `~/.airlock/ledger.db` | keyed hashes of values and passages per identity, your exceptions, crossing events | the values |
| `~/.airlock/runs/<pid>.json` | one per open `airlock run` session: process id, proxy port, identity name, start time. Removed when the session or its proxy ends, or skipped once its process is gone | anything the session sends |
| `~/.airlock/serve.log` | what the proxies started by `airlock run` say: one line per request (identity, types masked), refusals, crossings | requests and answers |
| memory only | each session's vault (value to placeholder), the local model's cache | |

Several airlocks share this folder, one proxy per port, so two rules hold
(both in `osutil.py`). The key and the token are written to a file of their own that then takes the
name in one step, so the first process wins and nobody reads half a key. Lines are added through
`open_append`, because on Windows a plain `open(path, "a")` lets processes overwrite each other's.

The vaults live only in the proxy's memory, so restarting the proxy starts every session's
numbering again. Placeholders left in a conversation from before are noted as foreign and
never reused for a new value.

## Testing

Each `tests/test_*.py` runs on its own with `python tests/test_x.py` and needs no network:
`tools/mock_upstream.py` stands in for the API and `tools/fake_local_model.py` for Ollama.
CI (`.github/workflows/tests.yml`) runs them on Ubuntu, macOS and Windows, plus
`demo/walkthrough.py` and the `ui/` dashboard's own tests and build.
