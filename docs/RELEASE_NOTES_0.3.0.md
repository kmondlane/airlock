# airlock 0.3.0

airlock keeps private details on your machine when you use Claude Code, and keeps your work and personal identities apart. 0.3.0 lets in only the sessions airlock starts, holds them to the proxy, gives every session its own placeholders, keeps placeholders for secrets out of your files, and adds a full local dashboard.

## Install

You need Python 3.10 or newer, [pipx](https://pipx.pypa.io), [Ollama](https://ollama.com) and Claude Code.

```sh
pipx install git+https://github.com/kmondlane/airlock@v0.3.0
ollama pull qwen2.5:3b
airlock init
airlock doctor
airlock run --monitor -- claude    # try it first: nothing is masked yet
airlock run -- claude              # protected
```

**Already have airlock?** Run `pipx install --force git+https://github.com/kmondlane/airlock@v0.3.0`, then `airlock doctor`. Builds of `main` since Dec 17 already called themselves 0.3.0, and a plain upgrade can leave them as they are.

## Before you upgrade

- **Only sessions started with `airlock run` get through.** Each request needs the token in `~/.airlock/token`, which `airlock run` passes for you. If you point Claude Code at the proxy by hand, add `x-airlock-token: <token>` to `ANTHROPIC_CUSTOM_HEADERS` and start the proxy yourself with `airlock serve`. Web pages, and any Host but 127.0.0.1, localhost and ::1, are refused.
- **Monitor mode needs its flag.** With `"mode": "monitor"` in the config, `airlock run` stops unless you add `--monitor`, so you can't work unprotected without knowing it.
- **Sessions share a proxy only with the same settings.** If another session's proxy on the port has other settings, `airlock run` stops and says so. `airlock run --port N -- claude` gives the session its own.
- **airlock covers the Anthropic API only, and now says so.** `airlock run` doesn't start when Claude Code is set to use Bedrock, Vertex, Foundry or another provider, or when a settings file names another API address. Behind a company gateway, set `AIRLOCK_UPSTREAM` to its address. `claude --cloud`, `--desktop`, `attach` and `agents` are refused too, and `/feedback` is off in an airlock session.
- **Unknown identity names are refused** everywhere, instead of falling back to the default.
- **Two kinds of "allow".** `airlock allow VALUE` still means "never mask this value". `airlock allow-crossing ID` is new: it lets a flagged detail, passage or file be in both identities. Block messages give the id.

## What's new

**A dashboard you can run your day from**
- `ui/` is a local dashboard on 127.0.0.1:8790: proxy and model status, requests, crossings, identities and settings. You can start and stop the proxy there and import note-taker exports. It never shows a value that airlock masked; its Identities page shows the lists you wrote yourself. It isn't part of the pipx install: clone the repo. It needs Node 22.5 or newer; see `ui/README.md`.
- The simpler `airlock dashboard` still works without Node.
- Both say what is really going on: whether the proxy is running, only monitoring, or not needed right now, and what happened to requests the local model failed on.

**Harder to leak**
- Claude Code's own settings can no longer lead a session around airlock. `airlock run` checks them at the start, holds Claude Code to the proxy (your own `--settings` are kept), and says so when a session ends and nothing from it came through. `airlock doctor` finds the settings to change.
- If your computer uses a web proxy (`HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`), Claude Code no longer sends it your requests before airlock has masked them.
- What Claude Code adds to a request in auto mode (your folders, git remotes and permission rules) is masked too, with the same placeholders as the chat.
- A name that is recognised late in a request, in a table or by the local model, is also masked where it stood earlier in that same request.
- A session is never filtered under another session's settings. Your own `airlock serve` still takes any session, and `airlock run` says so when the settings differ.
- The values in a project's `.env` files are masked from the first request on, also when the session joins a running proxy.
- A project can't put its own code in airlock's place, also when your `PYTHONPATH` includes that project. Use the `airlock` command for this, not `python -m airlock`.
- `airlock run` and the `ui/` dashboard check that what answers on the port is your airlock before they send it the token.
- Each session has its own placeholders, so a session can't be handed another session's values.
- A file edit that would write a secret's placeholder into a file is refused, and Claude is told why.
- Tool definitions, MCP servers' included, are masked, and the tools keep working.
- About 25 more secret formats are caught, and so are cut-off private keys, auth headers and short passwords. Secrets stay masked inside links, image addresses and HTML.
- Names in CSV and markdown tables, git authors and user names are masked by the rules, without the model.
- When two finds overlap, everything they cover is masked, not only one of them.
- A name on your list, in any mix of capitals, is blocked in the other identity every time, not only the first.
- A made-up `<system-reminder>` in a file no longer hides text from the local model. The model's replies must have the exact expected shape. A model on this computer is called directly, never through a web proxy.
- The local model can also read your `CLAUDE.md`, memory and recent commits. This is off by default, because it makes the first request slower. Turn it on with `"skip_harness_text_in_model": false`.
- A request whose size the proxy can't tell is refused. A secret that crosses identities never shows any of its characters. A user name and password in `HTTPS_PROXY` never appear in error messages.

**Several sessions at once**
- Closing one of several sessions on a port no longer cuts off the others. The proxy stops when the last one has ended, and no longer stays behind when a session is killed.
- Several sessions can start at once in a new airlock folder.
- On Windows, sessions running side by side no longer overwrite each other's log lines, so `airlock report` and the dashboards count every request.

**Clearer when something goes wrong**
- When the API can't be reached, the error says why and that nothing was sent. A connection that gets no answer gives up after 30 seconds instead of 10 minutes.
- An answer that the API cuts off ends with an error instead of looking whole.
- When the local model fails, the refusal says whether it isn't running, isn't pulled, was too slow or gave an unreadable reply.
- When airlock stops a file edit, the answer names the file and says why.
- A missing file, a busy port or a command that isn't installed gets one sentence and a next step instead of a traceback.

**Fewer false alarms**
- When the local model lists the words around a value too, only the value is masked, so those words no longer end up in your files.
- License texts, your git author name and Claude's commit trailer don't count as crossings.
- Code like `token = response.data.accessToken` is no longer masked.
- Claude Code's startup check no longer shows up as a blocked request.

**Faster on long sessions**
- In the measurement behind the change, masking one large turn went from 2.5 s to 1.1 s.

**Docs**
- `docs/ARCHITECTURE.md` follows one request through the code and lists what is kept where.

## Known limits

- **It doesn't catch everything.** The rules catch known formats of keys and tokens, emails, phone numbers, cards and common names. The local model finds other names and misses some, and text it reads can talk it out of masking. Put what matters in a `.env` file or on your list: those are matched exactly (in `.env`: values of 6 characters or more that aren't plain numbers).
- **It also masks some ordinary words.** A list of field names can teach it one, such as `version`, and then that word is masked in later requests too. `airlock allow WORD` stops that.
- **The default model isn't for commercial use.** qwen2.5:3b comes under [Qwen's research license](https://ollama.com/library/qwen2.5:3b-instruct/blobs/b5c0e5cf74cf). For commercial use, ask Qwen for a license or choose another model with `airlock init --model NAME`. airlock has only been tried with qwen2.5:3b.
- **Old chats hold the real values.** Claude Code saves chats on your computer with the real values in them. If you resume one without airlock, they are sent unmasked.
- **Auto mode's own check.** Anthropic asks proxies to pass its field unchanged. airlock changes it only where it holds a private value. The check kept working in our run against the live API. If a later version refuses the changed field, Claude Code uses its own check or asks you.
- **What airlock doesn't cover:** an organization's managed settings that change during a session, a script that starts Claude Code (checked at the start only), a `claude` that a shell command starts in another folder, and prompts you export yourself through OpenTelemetry or `http` hooks. The README has more.
- **Files written by shell commands or MCP servers** aren't checked for leftover placeholders.
- **Tested with** real Claude Code against a stand-in API, the offline tests on Linux, macOS and Windows, and Ollama with qwen2.5:3b on Windows. Against the live API there was one short auto mode session, on Windows with Claude Code 2.1.353 and the local model off: none of the made-up private values left the computer.

## Stop or remove it

The proxy stops by itself after your last `airlock run` session. To go without airlock, start `claude` as you always did. To remove it, end your sessions, run `pipx uninstall airlock` and delete `~/.airlock`. `ollama rm qwen2.5:3b` removes the model.

## License

MIT
