# airlock

**airlock masks keys, passwords and the names you list before Claude Code sends them to the cloud. It cuts
down what the model sees. It doesn't catch everything.**

It is a small proxy for Claude Code that runs on your computer. It swaps the private values it finds for
placeholders like `[[EMAIL_1]]` and `[[SECRET_2]]`, and puts the real ones back into the answer, so you and your
files see them. If the check fails, the request is refused.

| Kind | How airlock finds it | What it can miss |
|---|---|---|
| Keys, tokens, passwords | patterns for known formats, and words like `password=` next to them | formats it has no pattern for, passwords that nothing nearby marks as one |
| Values in your `.env` files | the exact value | short values, plain numbers, the same value written another way, secrets kept in other files |
| Names you list (clients, projects, your accounts) | the exact name, in capitals or not | other spellings, nicknames, names shorter than 3 letters |
| Emails, phone, card and US social security numbers, IP addresses | patterns | numbers written in other formats |
| Other names of people and companies, street addresses, anything else personal | **only with the local model**. Without it, a few easy cases, such as a common first name with a surname | some of them with the model, most of them without it |
| Images and PDFs | not read: left out of the request unless you allow them | |

Put what must not get out in a `.env` file or on your list. Nothing here replaces care with what you
give an agent. The [limits](#threat-model-and-limits) say more.

It also keeps your **identities** apart. Tag sessions as `work` or `personal` and airlock
flags it, live and afterwards, when one identity's details or passages show up in the other.
That covers the agent and also note takers (Otter, Granola, Fireflies) you use across accounts.

Built at the Sundai Club security hack (Dec 13, 2026), from the "local model filters what the
remote model sees" open problem in Vitalik Buterin's *Secure LLMs* post.

## See it in 60 seconds

No Ollama, no API key, no network: `python3 demo/walkthrough.py` (from a checkout) plays Claude
Code's requests through airlock against a stand-in API with a wiretap, and prints what really
left the machine on that run: which of the demo repo's made-up private values got through (some are names
listed in the demo's config), a work passage blocked in a personal session, a custom rule, the allow list and
monitor mode. Add `--ollama` to include your local model.

## Setup

You need Python 3.10+ and Claude Code. airlock itself has no other dependencies.

```sh
pipx install git+https://github.com/kmondlane/airlock   # or: pip install --user git+https://...
```

There is no release yet, so this installs `main` as it is today, and `airlock --version` says 0.3.0 for all of
them. To stay on one version, put its commit at the end: `git+https://github.com/kmondlane/airlock@COMMIT`.
`pipx runpip airlock freeze` shows the commit you have.

### Secrets and listed names (no model)

```sh
cd ~/code/some-project && airlock run --rules-only -- claude
```

That is all. airlock says at the start that it doesn't look for other names, addresses or personal
details in this mode. `airlock init` lets you list the names it should mask; it ends with a check that
reports the missing model as a failure; `airlock doctor --rules-only` checks for this mode. To always run this way, set
`"local_model": {"enabled": false}` in `~/.airlock/config.json`.

### Other names too (with a local model)

This needs [Ollama](https://ollama.com), which runs on Windows 10 22H2 or newer, macOS 14 or newer, and Linux. Its
[Windows guide](https://docs.ollama.com/windows) asks for at least 4 GB of disk space for Ollama itself. The default
model, [qwen2.5:3b](https://ollama.com/library/qwen2.5:3b), is a 1.9 GB download. We haven't measured how much
memory it needs. Its [license](https://ollama.com/library/qwen2.5:3b/blobs/b5c0e5cf74cf) is for non-commercial use: for
commercial use, ask Qwen for one or choose another model (`airlock init --model NAME`). We have only tried airlock
with qwen2.5:3b.

```sh
ollama pull qwen2.5:3b                                  # the local model
airlock init                                            # which folders are work, which are personal
airlock doctor                                          # checks everything and says how to fix it
cd ~/code/some-project && airlock run --monitor -- claude   # first days: log only, change nothing
airlock report                                          # what it would have masked or blocked
airlock allow "Some Public Name"                        # fix any false positives you see
cd ~/code/some-project && airlock run -- claude         # then protect for real
```

If Ollama or the model is missing, every request is refused. airlock doesn't switch to rules only by itself, unless you set
`"fail_closed": false` in the config.

Starting in monitor mode is optional but recommended: requests go out unchanged while you see
what airlock would do on your real work. Drop `--monitor` when the report looks right.

`airlock run` starts the proxy if it isn't already running. Sessions on the same port share it, and it
stops by itself when the last of them has ended, whichever that is. They share it only with the same
settings: `run` won't start a session on a proxy that another session started in monitor mode, with
another config or before you changed the config, or when only one of the two is `--rules-only`. Give that session a port of its own (`airlock run
--port 8797 -- claude`). To keep one proxy running for every session, run `airlock serve` in its own
terminal (then `run` uses it, and says so when its settings differ). `airlock dashboard --open` shows what airlock masked and blocked,
and any crossings between identities, on a local page. It never shows the private values.

`airlock init` asks for your work and personal folders, the work names that must never reach
personal sessions (company, clients, code names) and your email addresses, then writes
`~/.airlock/config.json` readable only by you. Use flags instead of questions with
`airlock init --no-prompt --work-path ~/code/acme --work-term "Acme Labs" --work-account me@acme.com`.

### Windows (PowerShell)

Install Python from python.org (tick "Add to PATH"), then pipx (`py -m pip install --user pipx`, then `py -m pipx ensurepath` and open a new window), and Ollama if you want the local model. Run each line on its own:

```powershell
pipx install git+https://github.com/kmondlane/airlock
cd C:\path\to\your\project
airlock run --rules-only -- claude
```

With the local model:

```powershell
ollama pull qwen2.5:3b
airlock init
airlock doctor
cd C:\path\to\your\project
airlock run -- claude
```

### From a checkout (no install)

```sh
git clone https://github.com/kmondlane/airlock && cd airlock
bin/airlock doctor            # Windows: .\bin\airlock.cmd doctor
bin/airlock run -- claude
```

`airlock report` lists anything that crossed between identities. If Ollama isn't running
and you didn't add `--rules-only`, airlock refuses to send anything: start the Ollama app and try again (`airlock doctor` says so). On Windows
`run` waits for Claude Code and returns its exit code, alerts show as a toast (or a tray
balloon), and paths like `C:\Users\you\code`, `C:/Users/you/code` and `/c/Users/you/code` all
match.

`run` sets `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` (plus a token and an identity header) and starts the
command. Other Claude Code settings can win over that address, so `run` refuses to start when a provider
switch (Bedrock, Vertex, Foundry and the like) is on or a settings file names another address, and gives
Claude Code its own address with `--settings`, which holds even if a settings file changes later. Your own
`--settings` are kept. That works for `claude` and
`npx @anthropic-ai/claude-code`. A script or shell that starts Claude Code gets the check at the start only, and `run`
says so. If a session ends and airlock never saw a request from it, `run` says that too. If you must
go through a company gateway, set `AIRLOCK_UPSTREAM` to its address. The proxy refuses everything else, web pages included: its answers hold your real
values. The token is in `~/.airlock/token`; to set things up by hand, add
`x-airlock-token: <token>` to `ANTHROPIC_CUSTOM_HEADERS`. Your normal login works: an API key, or a claude.ai subscription (airlock forwards
the `Authorization` header untouched).

`airlock init` writes `~/.airlock/config.json` (on Windows, `$HOME\.airlock\config.json`). You can also edit it by hand; see `demo/airlock.config.json`:

```json
{
  "default_identity": "personal",
  "identities": {
    "work":     {"paths": ["~/code/acme"], "denylist": ["Northwind Health", "Project Bluefin"],
                 "accounts": ["me@acme.com"]},
    "personal": {"paths": ["~/code/side"], "accounts": ["me@personal.example"]}
  },
  "on_cross_identity": "block"
}
```

Identity comes from the `--identity` header, else from which configured folder Claude Code is
working in, else `default_identity`. A name that isn't configured is refused, never treated as the default.

### Stop or remove airlock

- **Go without it:** start `claude` as you always did. airlock is only in sessions you start with `airlock run`,
  and it doesn't change Claude Code's settings. If you set `ANTHROPIC_BASE_URL` yourself, take it out again.
- **Old chats hold the real values.** Claude Code saves your chats on your computer with the real values in them. If you resume one
  without airlock, they are sent unmasked.
- **Stop it:** the proxy stops by itself when your last `airlock run` session ends. `airlock serve`, `airlock watch` and
  `airlock dashboard` stop with Ctrl-C in their terminal.

To remove it, end those first, then:

```sh
pipx uninstall airlock      # or: pip uninstall airlock
rm -r ~/.airlock            # its settings, lists, logs and keys
ollama rm qwen2.5:3b        # the model, if nothing else uses it
```

In PowerShell, the second line is `Remove-Item -Recurse -Force $HOME\.airlock`. If you set `AIRLOCK_HOME`, delete that
folder instead. If you ran airlock from a checkout, delete the checkout. Ollama has its own uninstaller:
[Windows](https://docs.ollama.com/windows), [macOS](https://docs.ollama.com/macos).

### Try it first: monitor mode

`airlock run --monitor -- claude` (or `airlock serve --monitor`) sends every request unchanged
and only records what airlock *would* have masked or blocked. Use it for a few days on real
work, check `airlock report` or the dashboard, fix false positives, then drop `--monitor`
(or set `"mode": "monitor"` / `"enforce"` in config.json). `airlock doctor` warns while
monitor mode is on, because nothing is protected in it, and `airlock run` without `--monitor`
won't start a session on a proxy in monitor mode, whoever set it. A proxy that is already running
keeps the mode it started with: stop it after you change the config.

### False positives: the allow list

```sh
airlock allow "Ada Lovelace" "Postgres"   # never mask these exact values
airlock allow --list
airlock allow --remove "Postgres"
```

A running proxy picks up the change on its next request. The allow list never unmasks a
secret, a `.env` value, your own denylist terms or account emails, or a custom rule's match.

### Your own patterns: custom rules

Ticket IDs, internal hostnames, customer or matter numbers: things only you know are private.
Add them to config.json; `identity` marks matches as belonging to that identity, so they are
also flagged if they turn up in the other one.

```json
"custom_rules": [
  {"name": "ticket", "pattern": "ACME-[0-9]+", "type": "TICKET", "identity": "work"},
  {"name": "hosts", "pattern": "[a-z0-9-]+\\.corp\\.acme\\.example", "type": "HOST"},
  {"name": "vault", "pattern": "vlt_[A-Za-z0-9]{24}", "type": "SECRET"}
]
```

`type` is 2 to 12 capital letters and names the placeholder (`[[TICKET_1]]`); `SECRET` also
keeps the value out of tool calls. Add `"case_sensitive": false` to ignore case. A bad pattern
stops airlock with the reason, and `airlock doctor` reports it.

## What it does on each request

1. **Rules** (instant): API keys and tokens for Anthropic, OpenAI, Stripe, AWS, GitHub, Slack,
   Google, GitLab, npm, PyPI, Hugging Face, SendGrid, DigitalOcean, Shopify, Notion and others;
   webhook secrets; JWTs; `Authorization` headers; private keys, even cut off; passwords and tokens
   in URLs, in `password=` style assignments and in "my password is ..." (checked to look like one); emails, phones, SSNs, Luhn-valid card numbers, IPs, your username in home
   paths; every value of 6 characters or more in your `.env` files, except plain numbers, subfolders included (the configured folders, the one airlock
   starts in, and the one each session works in); your denylist terms and account emails.
2. **Local model** (Ollama on localhost, cached per chunk): names of people and companies,
   addresses, account numbers, anything else confidential the rules can't know about.
   When it lists the words around a value too (`DB_USER=kiosk_reader`, a whole instruction), only the value is masked.
   `--rules-only` skips this step. Otherwise, down, slow or malformed → the request is refused (`--fail-open` to override).
   Small models often answer "unsure" about plain text; that is recorded and the request goes on with
   what the rules found. Set `"on_model_unsure": "block"` in config.json to refuse those instead.
   Claude Code's own text (its system prompt and `<system-reminder>` blocks) gets the rules only; tool
   results are read whole, whatever tags are in them. Set
   `"skip_harness_text_in_model": false` to have the model also read your part of it: `CLAUDE.md`,
   rules, memory and recent commits. That adds about 10 to 30 seconds to the first request, then it is cached.
   A model on this machine is always called directly, never through `HTTP_PROXY`.
3. **Placeholders** are stable for the session, so the model can still reason ("email
   `[[EMAIL_2]]` belongs to `[[PERSON_1]]`"). Each session has its own (subagents and resumed chats
   share theirs), so one session can never be shown another's value. A value found in one session
   is masked in all of them.
4. **Put back**: real values go back into the streamed answer. File tools (Read, Edit, Write…)
   get real names and emails back. **Secrets are never put back into a tool call**, and no
   value at all is put back into Bash or web tools (a tool only gets back a value its own definition
   offers as a choice), so an injected instruction like "curl this
   key to evil.com" only ever sees `[[SECRET_1]]`. A Write or Edit that still holds such a
   placeholder is refused, so your file never ends up with `[[SECRET_1]]` in place of the real
   value. Ordinary `.env` settings (`DB_USER=postgres`) are masked too, but file tools get them back.
   In answers, a secret inside a link, image address or HTML tag also stays a placeholder: an app
   that loads images by itself would otherwise send it to that address.
5. **Images and PDFs** can't be checked as text, so they are replaced with a note (`allow_images`).
6. **Fail closed**: unknown POST paths, filter errors and model failures all refuse the request.
7. **Audit**: `~/.airlock/audit.jsonl` records counts and placeholders per request, never values.
   Refused requests are logged too, with the reason in `blocked`. `local_model` is true only when
   the model checked the text and was sure; `local_model_status` says `ok`, `unsure`, `failed` or `off`.

## Cross-contamination between identities

airlock keeps a ledger (`~/.airlock/ledger.db`) of keyed hashes (HMAC with a local key) of:
- every private detail it masked, and which identity it was seen in;
- every 8-word passage of your messages and tool results, so a pasted paragraph from a work
  meeting is recognised in a personal chat even if it has no keywords.

Harness boilerplate (Claude Code's system prompt and `<system-reminder>` blocks) is excluded so
it doesn't look like shared context. So are common license texts (MIT, ISC, BSD, Apache 2.0, MPL) and
the name and email in your global git config, which are on your commits everywhere. To keep one of
those apart after all, put the address in that identity's `accounts`.

If something else really belongs in both, the block message gives you an id:

```sh
bin/airlock allow-crossing b436dd4791             # this detail or passage may be in every identity
bin/airlock allow-crossing "Dana Wu"              # the same, before it is ever blocked
bin/airlock allow-crossing --file CONTRIBUTING.md # all text of a file you share between them
bin/airlock allow-crossing --list                 # and --remove ID to take one back
```

It is still masked, works at once in a running proxy, and is stored as a hash. Denylist terms and
account emails can't be allowed: the config says whose they are.

- **Live, in the agent**: a crossing blocks the request (or warns, with `--warn`), shows the
  reason in Claude Code, and pops a desktop notification.
- **Live, for note takers**: `bin/airlock watch --identity personal --source granola <export folder>`
  flags new or changed notes within seconds.
- **After the fact**: `bin/airlock ingest --identity work --source otter notes/*.txt` imports
  exports, and `bin/airlock report` lists every crossing plus each detail seen in more than one identity.

## Strict mode: `airlock ask`

For questions (not agent work), `bin/airlock ask "question" private-files...` does what the
post describes: the local model writes the smallest generic question, you approve exactly
what leaves, and the local model applies the cloud's answer to your files. The files are
never sent, not even masked.

## Demo and tests

- `demo/walkthrough.py`: the 60-second offline walkthrough above; CI runs it on every change.
- `demo/DEMO.md`: a 4-minute stage script with a wiretap (`tools/tap.py`) that logs every
  byte sent to Anthropic, so you can `grep` it for the secret and get 0.
- `python3 tests/test_e2e.py`: offline end-to-end checks (mock API, wiretap, a stand-in local
  model). They check no private value crosses the wire, answers are rebuilt, secrets stay out
  of tool calls, model failure refuses requests, work passages are blocked in personal
  sessions, note-taker crossings are flagged, and the audit log holds no raw values.
- `python3 tests/test_detection.py`: the local model's "unsure" answers, audit fields, name
  rules and AI product names.
- `python3 tests/test_product.py`: `init`, `doctor`, the proxy's health check, `run`
  starting its own proxy, and the dashboard (counts, escaping, host check).
- `python3 tests/test_features.py`: the allow list (and that it never unmasks secrets),
  custom rules and their cross-identity flags, live config reload, and monitor mode.
- `python3 tests/test_file_safety.py`: no placeholder is ever written into your files, streamed or
  not, and secrets still never reach a tool call. `python3 tests/test_harness.py`: regressions found
  running real Claude Code. `npm test` in `ui/`: the dashboard never overwrites a config it can't read.
- `python3 tests/test_leaks.py`: malformed model replies, network proxies, secret formats, links.
- `python3 tests/test_access.py`: only sessions started by airlock get through, under a known identity.
- `python3 tests/test_shared_port.py`: sessions sharing a port keep their proxy whichever closes first,
  are never filtered under another session's settings, and have their own `.env` values masked from the first request.
- `python3 tests/test_own_code.py`: airlock runs its own code, whatever Python files the project holds.
- `python3 tests/test_routes.py`: no setting of Claude Code takes a session past the proxy without `run` saying so.
- `python3 tests/test_sessions.py`: each session has its own placeholders.
  `python3 tests/test_crossings.py`: what may be in two identities, and what still may not.
- `python3 tests/test_narrow.py`: ordinary words the local model lists stay readable, and real values beside them stay masked.
- `python3 tests/test_coverage.py`: project instructions, nested `.env` files, token counts, the audit log.
- `python3 tests/test_tools.py`: tool definitions are masked and the tools still work.
- `python3 tests/test_windows.py`: Windows behaviour, checked on any OS: `run` waits and keeps
  arguments with spaces, backslash and Git Bash paths, `C:\Users\...` home folders, the toast
  command (text passed only through environment variables), the `.cmd` launcher, and a
  cp1252 console.

## Threat model and limits

Lowers the risk of: private values ending up in what the provider (or anyone between you and it) keeps of your
prompts, files and tool output; an accidental `cat .env`; work and personal contexts mixing.

Does not protect against:
- **Detection misses.** Rules miss unusual secret formats. A 3B model misses some names, and text it reads can
  mislead it. With `--rules-only` most names aren't looked for at all. `.env` values and the denylist are
  matched exactly: put what matters there.
- **Text only the rules check**: skill and agent descriptions, `--append-system-prompt` and output styles
  can't be told apart from Claude Code's own prompt, so the local model skips them, and it would
  need minutes for tool definitions (MCP servers' included). Put names that appear there in the denylist.
- **Names of tools and their fields** can't be masked without breaking the tool. The proxy warns when one
  contains a denylist term or a known secret: rename that MCP server or turn it off.
- **Meaning leaks.** Masking `[[ORG_1]]` doesn't hide what the code does or the shape of the data.
- **Exfiltration through actions.** File tools get real names back, so a hijacked agent could
  write them somewhere and send the file later. Pair with a tool-call guard (openpet).
- **A project on your `PYTHONPATH`** (an empty entry there means the current folder). Python can run files from it
  before airlock starts. airlock leaves that folder out and stops if it sees that something was loaded from it, but a
  file made to deceive it could hide that. `bin/airlock` doesn't have this limit. Use the `airlock` command, not
  `python -m airlock`, which runs a package called airlock in the current folder instead.
- **Programs running as you** can read the token (and your files) and use the proxy.
- **Traffic that skips the proxy**: other apps, and server-side tools such as web search
  (the query is masked on the way out, but what the server looks up stays on the server). Claude Code's own
  housekeeping (feature flags, usage events, update checks) also goes straight to Anthropic. In our tests it
  held no prompt, file content or `.env` value. `/feedback` would send the whole conversation unmasked, so
  `airlock run` turns it off.
- **What you set up to send your prompts somewhere**: OpenTelemetry with `OTEL_LOG_USER_PROMPTS`, and hooks of
  type `http`. They get the real text, at the address you gave.
- **Sessions that aren't started by `airlock run`**: `claude --cloud`, the desktop and web apps, and background
  sessions (`claude attach`, the agents view) that you started without it. `run` refuses the first and the last, but the
  agents view inside a session can still open them. A `claude` that a shell command starts in *another* folder
  follows that folder's settings.
- **An organization's managed settings** win over everything airlock sets. `run` reads them when it starts
  and refuses if they lead elsewhere. It can't see ones that change during a session, or that come from
  Anthropic's server or a policy helper.
- **Your own `--settings` with a mistake in it** that makes Claude Code drop the file: airlock's part is dropped with it.
  Claude Code shows a settings error then. The check at the start still holds.
- **Over-masking** can make answers vaguer. That's the trade.
- **Files written by shell commands or other tools** (`cat > file`, MCP servers) aren't checked for
  leftover placeholders. Only Write, Edit, MultiEdit and NotebookEdit are.
- Note-taker coverage is via exports and watched folders, not those apps' own network traffic.

Tested here: real Claude Code 2.1 runs through the proxy against a mock API (masking,
identity routing, blocking), plus the offline suite on Linux, macOS and Windows. A first run
with real Ollama (qwen2.5:3b) on Windows found five problems, fixed in 0.2.0; a
re-run passed apart from a test port clash, fixed since. Answers in the shapes Anthropic documents
(text, tool calls, thinking, web search, error events) are tested offline against its published
examples (`tests/test_anthropic_shapes.py`); a run against the live API hasn't been recorded yet.
Run `airlock doctor` and try both before you demo.

## Layout

```
airlock_start.py    starts airlock from its own folder, whatever project you are in
airlock/own_code.py leaves the project out of Python's module search
airlock/__main__.py the `airlock` command and its subcommands
airlock/config.py   config file, identities, proxy token
airlock/detect.py   rules, .env loader, local-model detector
airlock/narrow.py   cuts what the local model lists down to the private part
airlock/engine.py   masking, putting values back (incl. streamed), identity and crossing checks
airlock/routes.py   keeps Claude Code's other settings from leading a session past the proxy
airlock/ledger.py   hashed provenance ledger (sqlite), including your exceptions
airlock/common/     public license texts that never count as a crossing
airlock/proxy.py    the HTTP proxy (stdlib only)
airlock/ask.py      strict "smallest question" mode
airlock/admin.py    `init` and `doctor`
airlock/dashboard.py  local dashboard and the numbers behind `report`
airlock/osutil.py   what differs between macOS, Linux and Windows
ui/                 the Next.js dashboard
tools/tap.py        wiretap for demos
tools/mock_upstream.py, tools/fake_local_model.py   test doubles
```

How a request moves through these, and what is kept where: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Prior art for the rules-only part: mirage-proxy, KeyClaw, PasteGuard. airlock adds the local
model pass, fails closed, keeps secrets out of tool calls, and adds identity separation.

## License

MIT. See [LICENSE](LICENSE).
