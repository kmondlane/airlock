# airlock 0.3.0

airlock keeps private details on your machine when you use Claude Code, and keeps your work and
personal identities apart. 0.3.0 locks the proxy to the sessions airlock starts, gives every
session its own placeholders, keeps placeholders out of your files, and adds a full local
dashboard.

## Install

```sh
pipx install git+https://github.com/kmondlane/airlock@v0.3.0
ollama pull qwen2.5:3b
airlock init
airlock doctor
airlock run --monitor -- claude
```

Already on 0.2.0: `pipx upgrade airlock` (or reinstall with the line above), then `airlock doctor`.

## Before you upgrade

- **Only sessions started with `airlock run` get through.** Each request needs the token in
  `~/.airlock/token`. `airlock run` passes it for you. If you point Claude Code at the proxy by
  hand, add `x-airlock-token: <token>` to `ANTHROPIC_CUSTOM_HEADERS`. Web pages, and any Host but
  127.0.0.1, localhost and ::1, are refused.
- **Sessions share a proxy only with the same settings.** If `airlock run` finds another session's
  proxy on its port in monitor mode, with another config, or from before you changed the config, it
  stops and says so. `airlock run --port N -- claude` gives the session its own.
- **airlock covers the Anthropic API only, and now says so.** `airlock run` doesn't start when Claude Code is set to
  use Bedrock, Vertex, Foundry or another provider, or when one of its settings files names another API address.
  Behind a company gateway, set `AIRLOCK_UPSTREAM` to its address. `claude --cloud`, `--desktop`, `attach` and `agents`
  are refused too, and `/feedback` is off in an airlock session.
- **Unknown identity names are refused** everywhere, instead of falling back to the default.
- **Two kinds of "allow".** `airlock allow VALUE` still means "never mask this value".
  `airlock allow-crossing ID` is new: it lets a flagged detail, passage or file be in both
  identities. Block messages give the id.

## What's new

**A dashboard you can run your day from**
- `ui/` is a local dashboard (T3 stack) on 127.0.0.1:8790: proxy and local-model status, the
  request feed, crossings, identities and policy, start and stop the proxy, load the model,
  import note-taker exports. It never shows a private value. Needs Node 22.5+; see `ui/README.md`.
  It runs on Next.js 16 and zod 4, and `npm audit` finds no known vulnerabilities in it.
  The simpler `airlock dashboard` still works without Node.
- The dashboards tell you what's really going on. In `ui/`, monitor mode reads "Monitoring" and
  each request reads "Would block" or "Sent unchanged", with what enforce mode would have done.
  It goes by the running proxy's own settings, not config.json, so a down local model is only
  said to refuse requests when the proxy fails closed. `airlock dashboard` now says when the
  proxy isn't running, is in monitor mode, or another program holds its port, with the command
  that fixes each.
- A stopped proxy is only shown as a problem when an `airlock run` session needs it. With no
  session open, both dashboards say it's off and nothing needs it, since `airlock run` starts
  it for each session. `airlock dashboard` also says what happened to requests the local model
  failed on: refused, sent with rules only, or sent unchanged in monitor mode.

- The Proxy log page in `ui/` shows the proxies `airlock run` starts too, and Requests shows dates.

**Clearer when something goes wrong**
- When the API can't be reached, the error says why (no network, nothing listening, the HTTPS
  proxy refused, a certificate that can't be verified) and that nothing was sent. A connection
  that gets no answer gives up after 30 seconds instead of 10 minutes; a slow answer once
  connected still gets 10 minutes.
- A stream the API cuts off ends with an `error` event instead of looking like a whole answer,
  and a cut-off non-streamed answer is a 502.
- When the local model fails, the refusal says whether it isn't running, the model isn't pulled,
  it was too slow or its reply was unreadable, and what to do.
- When airlock stops a file write that would put a secret's placeholder into your file, the answer
  names the file and says why, next to Claude Code's own "missing `file_path`" error.
- Several sessions can start at once in a new airlock folder. Before, some stopped with an error
  while the key file was being made.
- Closing one of several sessions on a port no longer cuts off the others. The proxy stops when the
  last one has ended, and no longer stays behind when a session is killed.
- On Windows, sessions running side by side no longer overwrite each other's lines in the proxy
  log and the audit log, so `airlock report` and the dashboards count every request.
- The commands answer a missing file, a busy port, a command that isn't on PATH or a missing
  `ANTHROPIC_API_KEY` with one sentence and a next step instead of a traceback.

**Harder to leak**
- Claude Code's own settings can no longer lead a session around airlock, unmasked. Before, a provider switch or an
  address in a settings file did, also when the file changed during the session. `airlock run` checks at the start, holds
  Claude Code to the proxy with `--settings` (yours are kept), and says so when a session ends and nothing from it came
  through. `airlock doctor` finds the settings to change.
- With `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` set, Claude Code sent its requests to that web proxy before airlock had
  masked them, unless `NO_PROXY` listed this computer. `airlock run` now adds it.
- What Claude Code adds to a request in auto mode (your folders, git remotes and permission rules) is masked
  too, and a name that is recognised late in a request is masked where it stood earlier in it.
- A session is never filtered under another session's settings. Before, one that landed on a port
  where another session ran in monitor mode had its requests sent unchanged. (Your own `airlock serve`
  still takes any session, and `airlock run` says so when the settings differ.)
- The values in a project's `.env` files are masked from the first request on, also in a session that
  joins a running proxy. Before, the request for a title could go out with one in it.
- A project with its own Python package called `airlock`, or with files named like Python's own modules,
  can't take the place of airlock's code, also when your `PYTHONPATH` includes that project. Use the
  `airlock` command for this, not `python -m airlock`.
- Each session has its own placeholders, so a session can't be handed another session's values.
- A file write (Write, Edit, MultiEdit, NotebookEdit) that would put a secret's placeholder into a
  file is refused, and the model is told why. Your files never get `[[SECRET_1]]`.
- Tool definitions, MCP servers' included, are masked, and the tools keep working.
- About 25 more secret formats, cut-off private keys, auth headers and short passwords; secrets
  stay masked inside links, image addresses and HTML.
- The local model reads project instructions, memory and commits too, and a fake
  `<system-reminder>` in a file can't hide text from it. Its replies must be the exact expected
  shape, and it is always called directly, never through a system proxy.
- A request the proxy can't size is refused rather than answered unchecked, and a secret that
  crosses identities never shows any of its characters in logs, alerts or the dashboard.
- A user name and password in `HTTPS_PROXY` never appear in error messages.

**Fewer false alarms**
- When the local model lists the words around a value too (a whole instruction, or
  `DB_USER=kiosk_reader`), only the value is masked, so those words no longer end up in your files.
- License texts, your git author name and Claude's commit trailer don't count as crossings,
  and installed copies now ship the license texts this depends on.
- Code like `token = response.data.accessToken` is no longer masked.
- Claude Code's startup check no longer shows up as a blocked request.

**Faster on long sessions**
- Choosing between overlapping finds no longer compares each with every other, which took most
  of the masking time on a long session's request. In the measurement behind the change, one
  large turn went from 2.5 s to 1.1 s.

**Docs and tests**
- `docs/ARCHITECTURE.md` follows one request through the code and lists what is kept where.
- Put-back is tested against Anthropic's published example answers (text, tool calls, thinking,
  web search, error events), which also removed a stray blank line at the end of every stream.

## Known limits

- Detection is best effort. Rules catch keys, tokens, emails, phones, cards and common names;
  the local model catches the rest, and text it reads can try to talk it out of masking. Put
  what matters in `.env` files and the denylist, which are deterministic.
- Tested with real Claude Code against a stand-in API, the offline suite on Linux, macOS and
  Windows, and Ollama with qwen2.5:3b on Windows. Answers in the shapes Anthropic documents are
  tested offline against its published examples; a run against the live API hasn't been
  recorded yet.
- What airlock doesn't cover: an organization's managed settings that change during a session, a script that starts Claude
  Code (checked at the start only), a `claude` started by a shell command in another folder, and prompts you export
  yourself through OpenTelemetry or `http` hooks. Claude Code's housekeeping calls go straight to Anthropic; our made-up
  secrets weren't in them. The README has the full list.
- Files written by shell commands or MCP servers aren't checked for leftover placeholders.

## License

MIT
