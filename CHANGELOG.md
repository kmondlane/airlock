# Changelog

## 0.3.0 (unreleased)

Before you upgrade
- Only sessions started with `airlock run` can use the proxy. Each request needs the token in `~/.airlock/token`; if you set `ANTHROPIC_BASE_URL` by hand, add `x-airlock-token: <token>` to `ANTHROPIC_CUSTOM_HEADERS`. Web pages and any Host but 127.0.0.1, localhost and ::1 are refused.
- Sessions share a proxy that `airlock run` started only if their settings are the same. `airlock run` now refuses to start on a port where another session's proxy runs in monitor mode, with another config, or from before you changed the config; it says so, and `--port N` gives the session its own. A session you set up by hand needs a proxy you started with `airlock serve`.
- An identity name that isn't in your config is refused (by the proxy, the commands and `default_identity`) instead of falling back to the default identity.
- `airlock allow` still means "never mask this value". The new `airlock allow-crossing ID` lets a flagged detail, passage or file be in every identity.

New
- `airlock run --rules-only -- claude` works without Ollama or a local model. It masks what the rules find (keys, passwords, emails and the like), `.env` values and the names you listed. It doesn't look for other names, addresses or personal details, and says so at the start, in `airlock doctor`, in `airlock report` and on both dashboards. Without the flag nothing changes: if the local model is missing, requests are refused. The two kinds of session don't share a proxy that `airlock run` started. `airlock doctor --rules-only` checks the setup for it, and `airlock serve` takes the same flag (`--no-llm` still works).
- Dashboard in `ui/` (T3 stack: Next.js, tRPC, Tailwind) for status, requests, crossings, identities, settings and note imports, on 127.0.0.1:8790. `airlock dashboard` is still there and needs no Node.
- Each session gets its own placeholders, so one session can't be shown another's values. What one session found is still masked in all of them.
- `airlock allow-crossing ID` (and `--list`, `--remove`): exceptions to crossings, stored as hashes. Block messages give the id.
- Tool definitions, MCP servers' included, are masked. A value a tool offers as a choice is put back only into calls to that tool, and never a secret. airlock warns when a tool's or field's name holds a private value.
- Big requests are masked faster: choosing between overlapping finds no longer compares each with every other, which took seconds on a long session's request.
- The `ui/` dashboard shows monitor mode: the proxy reads "Monitoring", requests read "Would block" or "Sent unchanged", and each request says what enforce mode would have done. A port held by another program reads "Port in use", not "Running".
- `airlock dashboard` checks the proxy (`--proxy-port`, default 8787, 0 to skip) and says when it isn't running, when another program holds its port, or when it only monitors, each with the command that fixes it. Before the first request it shows how to start one instead of empty tables.
- `docs/ARCHITECTURE.md`: what each module does, one request from the token check to the streamed answer, what gets a real value back and what is kept on disk.

Safer
- Write, Edit, MultiEdit and NotebookEdit calls that still hold a secret's placeholder are refused, with the reason given to the model, so a placeholder never lands in your files.
- The local model's replies must have the exact expected shape; a model on this machine is called directly, never through HTTP_PROXY or the Windows system proxy.
- About 25 more secret formats, cut-off private keys, `Authorization` headers and short passwords are caught; secrets stay placeholders inside links, image addresses and HTML tags.
- The local model now also reads CLAUDE.md, rules, memory, commits and messages sent mid-turn (with `skip_harness_text_in_model` off) and what you type after a slash command; a made-up `<system-reminder>` in a file no longer hides text from it.
- `.env` files in subfolders and in the session's folder are loaded, and a value with a comment after it (`LOGIN=abc # prod`) is also known without the comment; token counts get the same cross-identity check as messages; every refused request is in the audit log.
- Names in CSV and markdown tables, git authors and user names are masked; code such as `token = response.data.accessToken` no longer is.
- `airlock run` never runs a Python file or program from the folder you start it in: the proxy it starts and both launchers leave that folder out of Python's module search, and on Windows `claude` and `git` are looked up on PATH only. There, cmd.exe inside the session also no longer runs a program from the current folder by its bare name.
- The same now holds for every airlock command, however you installed it, and also when `PYTHONPATH` includes the project (an empty entry there, such as a `:` too many, means the current folder). Before, a project with its own Python package called `airlock` was run in place of airlock then, and nothing was filtered. If Python has loaded a file from there before airlock starts, airlock stops and names it. Reinstall airlock to get this: the `airlock` command itself changed (`pip install --upgrade` keeps the old one when the version number is the same; add `--force-reinstall`).
- `airlock run` stops when the proxy is in monitor mode and you didn't add `--monitor`, also when config.json says `"mode": "monitor"`. It says so when the proxy fails open or runs without the local model.
- `airlock run` and the `ui/` dashboard check that whatever answers on the port knows your token before they send it.
- When two finds overlap, everything they cover is masked, not only the one that won: with `MAIL_DOMAIN=mail.acme.example` in `.env`, `dana@mail.acme.example` is masked whole.
- A denylist term in another case, an account email in another case or a custom rule's match is blocked in the other identity every time, not only the first.
- `airlock run` no longer lets Claude Code's own settings lead a session past the proxy, unmasked. It refuses to start when a provider switch (Bedrock, Mantle, Claude on AWS, Vertex, Claude on Google Cloud, Foundry) is on in the terminal or in a settings file, when a settings file has an `ANTHROPIC_BASE_URL` of its own, and for `claude --cloud`, `--remote`, `--desktop`, `attach` and `agents`. It also pins the address with `--settings`, so a settings file that changes during the session makes no difference (for `claude` and `npx`; a script that starts Claude Code gets the check at the start only). For a company gateway, set `AIRLOCK_UPSTREAM`.
- With `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` set and no `NO_PROXY` for this computer, Claude Code sent its requests to that web proxy before airlock had masked them. `airlock run` now adds `127.0.0.1,localhost` to `NO_PROXY`.
- `/feedback` and the session survey are off in an `airlock run` session: they send the conversation unmasked.
- `airlock run` says so when a session ends and nothing from it came through the proxy, and `airlock doctor` finds the settings above.
- A working folder on a network share is compared with your configured folders by name only, never opened.
- A value goes back into a call to a tool that offers it only when the tool's definition has the value itself, not just its placeholder.
- License texts, your global git author and Claude's commit trailer don't count as crossings, and an installed copy now ships those license texts (#8).
- A request body the proxy can't size (chunked, or a bad Content-Length) is refused with 411 instead of being answered unchecked (#9).
- A secret that crosses identities shows only its type and id, never its first and last characters (#10).
- The dashboard runs on Next.js 16, zod 4 and env-nextjs 0.13. `npm audit` listed 4 high and 1 moderate advisories in its production dependencies on the old versions and finds none now (#13).

Fixes
- When several sessions share a port, closing one no longer cuts off the others. The proxy used to belong to the session that started it and stopped with it; now it stops when the last session has ended. It also no longer stays behind when that session is killed.
- A session can't be filtered under another's settings without a word. Before, `airlock run` joined whatever proxy was on the port, so its requests went out unchanged if another session had started that proxy with `--monitor`, and an open session whose proxy was gone could end up on such a proxy. Now `airlock run` refuses such a proxy, and each request on a shared proxy says which settings its session was started with, so a later proxy with others refuses it. Your own `airlock serve` still takes any session; `airlock run` says so when its settings differ.
- The values in your project's `.env` files are masked from a session's first request on, also when another session or `airlock serve` started the proxy. Before, Claude Code's request for a title, which holds your prompt but doesn't name the folder, could go out first with such a value in it.
- Windows: two proxies started at the same moment can't both take one port.
- Several sessions started at once in a new airlock folder all start, with one key and one token between them. Before, some stopped with `FileExistsError` while the key file was being made, and one could have read it half-written. A key file that is damaged now stops airlock with a reason instead of being used, and `airlock doctor` reports it.
- Windows: sessions running at the same time no longer overwrite each other's lines in `serve.log` or `audit.jsonl`, so the log, `airlock report` and the dashboards no longer miss requests.
- When the local model lists a whole instruction or `DB_USER=kiosk_reader` as private, only the private part is masked, so Claude no longer writes the instruction or the setting's name into your file. A name, email and phone listed together get a placeholder each.
- The dashboard's Stop only stops a proxy it started, never another program that reused its process id.
- The dashboard won't save over a config file it can't read.
- macOS: the proxy no longer waits up to half a minute on a reverse-DNS lookup before it listens.
- When the API can't be reached, the error says why (no network, nothing listening, the HTTPS proxy refused, a certificate that can't be verified) and that nothing was sent. A stream the API cuts off now ends with an `error` event instead of looking like a whole answer, and a cut-off or unreadable non-streamed answer is a 502. A user name and password in `HTTPS_PROXY` are never shown, and an `HTTPS_PROXY` that isn't a usable address is a clear 502.
- Connecting to the API (or through `HTTPS_PROXY`) gives up after 30 seconds with "no answer while connecting" and "Nothing was sent", instead of waiting 10 minutes. Once connected, the API still gets 10 minutes for each wait, for long answers and thinking.
- When the local model fails, the refusal says which case it is (not running, model not pulled, too slow, unreadable reply) and what to do.
- The `ui/` dashboard goes by the running proxy's settings (mode, fail-closed, `--fail-open`, `--no-llm`) instead of config.json, so its cards can't disagree with what the proxy does. A down local model is said to refuse requests only when the proxy fails closed, with `ollama serve` to copy. When the dashboard can't start the proxy it says why, and when config.json can't be read the Policy card says its rows are defaults.
- The `ui/` Proxy log page also shows the log of proxies that `airlock run` starts, Requests shows dates and keeps its last column in view on narrower windows, and Settings no longer says that a request the local model is unsure about is refused (by default it is sent, with what was found masked). `npm run dev` no longer writes `ui/AGENTS.md`.
- Neither dashboard calls a busy or slow airlock "another program", and on Windows a closed proxy port reads as stopped.
- Both dashboards show a stopped proxy in red only while an `airlock run` session needs it; with none open it reads "Off" and says nothing needs it. `airlock run` notes its session in `~/.airlock/runs/` while the command runs. The `ui/` sidebar uses the same states as the Proxy card.
- `airlock dashboard` says what happened to requests the local model failed on (refused, sent with rules only, or sent unchanged in monitor mode) instead of one sentence that didn't fit monitor mode.
- The commands say what's wrong in one sentence with a next step instead of a traceback: a missing file or a folder (`scan`, `ingest`, `ask`, `allow-crossing --file`), a busy port (`serve`, `dashboard`), a command that isn't on PATH (`run`), a missing `ANTHROPIC_API_KEY` (`ask`, before the local model runs). `ingest` checks every file before writing anything, `watch` refuses a folder that doesn't exist, and `report` says "Crossings" like both dashboards.
- `airlock dashboard` has a `<main>` landmark, labelled table headers and a link to pause its 10-second refresh.
- Claude Code's startup check (`HEAD /api/hello`, sent without a token) no longer counts as a blocked request. It is still refused and never sent on. `airlock report` no longer counts a refused request as "sent unchanged" in monitor mode.
- When airlock refuses a file write, the answer says which file and why. Before, Claude Code only showed that `file_path` was missing. Claude is told the real reason too, instead of that error, so it doesn't blame its own call and try again.
- `tests/test_e2e.py` picks free ports and its own config, so it passes beside a running Ollama or airlock.
- CI builds and tests the dashboard and runs Python 3.10 (#11).

Tests
- Put-back is tested against Anthropic's published example answers: streamed text, tool calls, thinking with its signature, web search, ping and error events, and a plain message, also through the proxy over HTTP. A stream's end no longer gets an extra blank line.

## 0.2.0 (Dec 15, 2026, not tagged)

New
- MIT license.
- Monitor mode (`--monitor`, or `"mode": "monitor"`): requests go out unchanged and the audit log, report and dashboard show what would have been masked or blocked, so you can try airlock on real work before it changes anything.
- Allow list (`airlock allow VALUE`, `--list`, `--remove`) for false positives. It never unmasks secrets, `.env` values, your denylist or accounts. A running proxy picks up changes on its next request.
- `demo/walkthrough.py`: a 60-second offline walkthrough that prints what really left the machine; CI runs it.
- More common first names (Dana, Ada, Linus and others) are caught by the rules without the local model.
- Custom rules in config.json for your own patterns (ticket IDs, internal hosts, customer numbers), with their own placeholder type and an optional owning identity so they are flagged across identities.

Fixes from a real run with Ollama on Windows
- Work and personal sessions are told apart again with current Claude Code, which sends the working folder in an early user message instead of the system prompt. Before this, every session fell back to the default identity.
- A folder is matched to work or personal even when it reaches airlock by a symlink or a Windows short name.
- `airlock init` succeeds once the config is written, even when the setup check finds a problem such as port 8787 being taken by an older proxy; it takes `--port` for that check.

Setup and everyday use
- Install with `pipx install git+https://github.com/kmondlane/airlock`; the `airlock` command works on macOS, Linux and Windows.
- `airlock init` writes your config (work and personal folders, work names, email addresses), readable only by you, and won't overwrite an existing one without `--force` (which keeps a `.bak`).
- `airlock doctor` checks Python, the config, Ollama and the model, the proxy and Claude Code, and says how to fix each problem.
- `airlock run` starts the proxy for the session if it isn't running and stops it afterwards (`--no-start` for the old behaviour).
- `airlock dashboard` shows requests, what was masked, why requests were blocked, the local model's status and cross-identity flags on a local page. It never shows private values and only answers requests addressed to 127.0.0.1 or localhost.
- `airlock report` now starts with a request summary.
- The proxy answers `GET /airlock/health` itself; it never goes upstream.
- `airlock --version`.

Fixes from the first real Ollama run
- A local model answering "unsure" about plain text no longer blocks the request. It is recorded, and `"on_model_unsure": "block"` restores the old behaviour.
- Refused requests (model down, unknown path, filter errors) are written to the audit log.
- A second person's full name in notes is masked by the rules, without the model.
- The audit log's `local_model` is true only when the model checked the text and was sure; `local_model_status` gives `ok`, `unsure`, `failed` or `off`.
- AI model and product names (Claude Opus, GPT, ...) are never masked.

## 0.1.0 (Dec 13, 2026)

First version, built at the Sundai Club security hack: the proxy, rules and local model, placeholders put back locally, identity ledger, note-taker ingest and watch, report, `ask`, Windows support.
