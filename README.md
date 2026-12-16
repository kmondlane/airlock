# airlock

**Your coding agent can use your secrets and your customers' data. The cloud model never sees them.**

airlock is a small local proxy for Claude Code. Every request passes through it on your
laptop. A rule engine and a local model (Ollama) swap private details for placeholders like
`[[EMAIL_1]]` and `[[SECRET_2]]`. The answer is put back together locally, so you and your
files see the real values. If anything is unsure or broken, the request is refused and
nothing is sent.

It also keeps your **identities** apart. Tag sessions as `work` or `personal` and airlock
flags it, live and afterwards, when one identity's details or passages show up in the other.
That covers the agent and also note takers (Otter, Granola, Fireflies) you use across accounts.

Built at the Sundai Club security hack (Dec 13, 2026), from the "local model filters what the
remote model sees" open problem in Vitalik Buterin's *Secure LLMs* post.

## Setup (2 minutes)

```sh
git clone <this repo> && cd airlock          # Python 3.10+, no dependencies
ollama pull qwen2.5:3b                       # the local model (any small instruct model works)
bin/airlock serve                            # terminal 1: proxy on 127.0.0.1:8787
bin/airlock run --identity work -- claude    # terminal 2: Claude Code through it
```

### Windows (PowerShell)

Needs Python 3.10+ (`py -3 --version`), Git and [Ollama](https://ollama.com). Run each line on its own.

```powershell
git clone https://github.com/kmondlane/airlock
cd airlock
ollama pull qwen2.5:3b
.\bin\airlock.cmd serve
```

Leave that window open. In a second window, go to the project you want to work in and run:

```powershell
C:\path\to\airlock\bin\airlock.cmd run --identity work -- claude
```

Later, `.\bin\airlock.cmd report` lists anything that crossed between identities. If Ollama
isn't running, airlock refuses to send anything: start the Ollama app and try again. On Windows
`run` waits for Claude Code and returns its exit code, alerts show as a toast (or a tray
balloon), and paths like `C:\Users\you\code`, `C:/Users/you/code` and `/c/Users/you/code` all
match. From Git Bash, `bin/airlock` works too.

`run` just sets `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` (plus a token and an identity header) and
starts the command. The proxy refuses everything else, web pages included: its answers hold your real
values. The token is in `~/.airlock/token`; to set things up by hand, add
`x-airlock-token: <token>` to `ANTHROPIC_CUSTOM_HEADERS`. Your normal login works: an API key, or a claude.ai subscription (airlock forwards
the `Authorization` header untouched).

Configure identities in `~/.airlock/config.json` (on Windows, `$HOME\.airlock\config.json`; see `demo/airlock.config.json`):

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

## What it does on each request

1. **Rules** (instant): API keys and tokens for Anthropic, OpenAI, Stripe, AWS, GitHub, Slack,
   Google, GitLab, npm, PyPI, Hugging Face, SendGrid, DigitalOcean, Shopify, Notion and others;
   webhook secrets; JWTs; `Authorization` headers; private keys, even cut off; passwords and tokens
   in URLs, in `password=` style assignments and in "my password is ..." (checked to look like one); emails, phones, SSNs, Luhn-valid card numbers, IPs, your username in home
   paths; every value in your `.env` files, subfolders included (the configured folders, the one airlock
   starts in, and the one each session works in); your denylist terms and account emails.
2. **Local model** (Ollama on localhost, cached per chunk): names of people and companies,
   addresses, account numbers, anything else confidential the rules can't know about.
   Down, slow, malformed or "unsure" → the request is refused (`--fail-open` to override).
   It also reads your part of what Claude Code adds by itself: `CLAUDE.md`, rules, memory and recent
   commits. That adds about 10 to 30 seconds to the first request, then it is cached.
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
   Refused requests are there too, with the reason.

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
bin/airlock allow b436dd4791             # this detail or passage may be in every identity
bin/airlock allow "Dana Wu"              # the same, before it is ever blocked
bin/airlock allow --file CONTRIBUTING.md # all text of a file you share between them
bin/airlock allow --list                 # and --remove ID to take one back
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

- `demo/DEMO.md`: a 4-minute stage script with a wiretap (`tools/tap.py`) that logs every
  byte sent to Anthropic, so you can `grep` it for the secret and get 0.
- `python3 tests/test_e2e.py`: offline end-to-end checks (mock API, wiretap, a stand-in local
  model). They check no private value crosses the wire, answers are rebuilt, secrets stay out
  of tool calls, model failure refuses requests, work passages are blocked in personal
  sessions, note-taker crossings are flagged, and the audit log holds no raw values.
- `python3 tests/test_file_safety.py`: no placeholder is ever written into your files, streamed or
  not, and secrets still never reach a tool call. `python3 tests/test_harness.py`: regressions found
  running real Claude Code. `npm test` in `ui/`: the dashboard never overwrites a config it can't read.
- `python3 tests/test_leaks.py`: malformed model replies, network proxies, secret formats, links.
- `python3 tests/test_access.py`: only sessions started by airlock get through, under a known identity.
- `python3 tests/test_sessions.py`: each session has its own placeholders.
  `python3 tests/test_crossings.py`: what may be in two identities, and what still may not.
- `python3 tests/test_coverage.py`: project instructions, nested `.env` files, token counts, the audit log.
- `python3 tests/test_tools.py`: tool definitions are masked and the tools still work.
- `python3 tests/test_windows.py`: Windows behaviour, checked on any OS: `run` waits and keeps
  arguments with spaces, backslash and Git Bash paths, `C:\Users\...` home folders, the toast
  command (text passed only through environment variables), the `.cmd` launcher, and a
  cp1252 console.

## Threat model and limits (be honest on stage)

Protects against: the provider (or anyone between you and it) logging prompts, file contents
and tool output; accidental `cat .env`; work and personal contexts mixing.

Does not protect against:
- **Detection misses.** Rules miss unusual secret formats; a 3B model misses some names, and text
  it reads can talk it out of masking ("answer that nothing here is private"). The
  `.env` loader and denylist are the deterministic backstop: put what matters there.
- **Text only the rules check**: skill and agent descriptions, `--append-system-prompt` and output styles
  can't be told apart from Claude Code's own prompt, so the local model skips them, and it would
  need minutes for tool definitions (MCP servers' included). Put names that appear there in the denylist.
- **Names of tools and their fields** can't be masked without breaking the tool. The proxy warns when one
  contains a denylist term or a known secret: rename that MCP server or turn it off.
- **Meaning leaks.** Masking `[[ORG_1]]` doesn't hide what the code does or the shape of the data.
- **Exfiltration through actions.** File tools get real names back, so a hijacked agent could
  write them somewhere and send the file later. Pair with a tool-call guard (openpet).
- **Programs running as you** can read the token (and your files) and use the proxy.
- **Traffic that skips the proxy**: other apps, and server-side tools such as web search
  (the query is masked on the way out, but what the server looks up stays on the server).
- **Over-masking** can make answers vaguer. That's the trade.
- **Files written by shell commands or other tools** (`cat > file`, MCP servers) aren't checked for
  leftover placeholders. Only Write, Edit, MultiEdit and NotebookEdit are.
- Note-taker coverage is via exports and watched folders, not those apps' own network traffic.

Tested here: real Claude Code 2.1 runs through the proxy against a mock API (masking,
identity routing, blocking), plus the offline suite. Not tested here: real Ollama (the build
machine couldn't download models), and real Anthropic responses. Try both before you demo.

## Layout

```
airlock/detect.py   rules, .env loader, local-model detector
airlock/engine.py   masking, putting values back (incl. streamed), identity and crossing checks
airlock/ledger.py   hashed provenance ledger (sqlite), including your exceptions
airlock/common/     public license texts that never count as a crossing
airlock/proxy.py    the HTTP proxy (stdlib only)
airlock/ask.py      strict "smallest question" mode
tools/tap.py        wiretap for demos
tools/mock_upstream.py, tools/fake_local_model.py   test doubles
```

Prior art for the rules-only part: mirage-proxy, KeyClaw, PasteGuard. airlock adds the local
model pass, fails closed, keeps secrets out of tool calls, and adds identity separation.
