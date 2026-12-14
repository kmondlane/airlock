# airlock 0.2.0

airlock keeps private details on your machine when you use Claude Code, and keeps your work and
personal identities apart. 0.2.0 turns the Sundai Club hack into something you can install and
live with.

## Install

```sh
pipx install git+https://github.com/kmondlane/airlock
ollama pull qwen2.5:3b
airlock init
airlock doctor
airlock run --monitor -- claude
```

Want to see it first? From a checkout, `python3 demo/walkthrough.py` runs offline in about a minute.

## What's new

**Easy to set up**
- One-command install with pipx. The `airlock` command works on macOS, Linux and Windows.
- `airlock init` asks which folders are work and which are personal, and writes a config only you can read.
- `airlock doctor` checks Python, the config, Ollama and the model, the proxy and Claude Code, and says how to fix each problem.
- `airlock run` starts the proxy for the session if it isn't running, and stops it afterwards.
- `airlock dashboard` is a local page with requests, what was masked, blocks and crossings between identities. It never shows a private value.

**Easy to trust**
- Monitor mode (`--monitor`): requests go out unchanged, and the report and dashboard show what airlock would have masked or blocked. Try it on real work before it changes anything.
- Allow list (`airlock allow "Name"`): fix false positives without turning detection off. It never unmasks secrets, `.env` values, your denylist or your accounts.
- Custom rules: your own patterns (ticket IDs, internal hosts, customer numbers), with their own placeholder type and an optional owning identity, so they are flagged when they cross into the other identity.
- Every request is in the audit log, including refusals and why. The log says whether the local model checked the text and was sure.

**Fixes from real runs with Ollama**
- Work and personal sessions are told apart with current Claude Code, which moved the working-folder line out of the system prompt.
- Folders reached through a symlink or a Windows short name are matched.
- A local model that answers "unsure" on plain text no longer blocks it by default (set `on_model_unsure` to `block` to keep the strict behaviour).
- More common first names are caught by the rules alone, and AI product names in commit trailers are left alone.
- `airlock init` doesn't fail when port 8787 is taken, and takes `--port`.

## Known limits

- Detection is best effort. The rules catch keys, tokens, emails, phones, card numbers and common names; the local model catches the rest. Hyphenated first names (Mary-Kate) aren't caught by the rules alone.
- Images and PDFs can't be checked as text, so they are dropped unless you allow them.
- airlock protects what Claude Code sends to the API. It doesn't cover other tools or MCP servers that talk to the network on their own.
- Tested with Claude Code on macOS, Linux and Windows, and with Ollama and qwen2.5:3b on Windows.

## License

MIT
