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
- **Unknown identity names are refused** everywhere, instead of falling back to the default.
- **Two kinds of "allow".** `airlock allow VALUE` still means "never mask this value".
  `airlock allow-crossing ID` is new: it lets a flagged detail, passage or file be in both
  identities. Block messages give the id.

## What's new

**A dashboard you can run your day from**
- `ui/` is a local dashboard (T3 stack) on 127.0.0.1:8790: proxy and local-model status, the
  request feed, crossings, identities and policy, start and stop the proxy, load the model,
  import note-taker exports. It never shows a private value. Needs Node 22.5+; see `ui/README.md`.
  The simpler `airlock dashboard` still works without Node.

**Harder to leak**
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

**Fewer false alarms**
- License texts, your git author name and Claude's commit trailer don't count as crossings,
  and installed copies now ship the license texts this depends on.
- Code like `token = response.data.accessToken` is no longer masked.

## Known limits

- Detection is best effort. Rules catch keys, tokens, emails, phones, cards and common names;
  the local model catches the rest, and text it reads can try to talk it out of masking. Put
  what matters in `.env` files and the denylist, which are deterministic.
- Tested with real Claude Code against a stand-in API, the offline suite on Linux, macOS and
  Windows, and Ollama with qwen2.5:3b on Windows. Not yet tested end to end against real
  Anthropic responses.
- Files written by shell commands or MCP servers aren't checked for leftover placeholders.
- The dashboard's dependencies (Next.js 15, zod 3) have published advisories whose fixes need
  major upgrades; the dashboard only answers on 127.0.0.1.

## License

MIT
