# Changelog

## 0.2.0 (unreleased)

New
- MIT license.
- Monitor mode (`--monitor`, or `"mode": "monitor"`): requests go out unchanged and the audit log, report and dashboard show what would have been masked or blocked, so you can try airlock on real work before it changes anything.
- Allow list (`airlock allow VALUE`, `--list`, `--remove`) for false positives. It never unmasks secrets, `.env` values, your denylist or accounts. A running proxy picks up changes on its next request.
- `demo/walkthrough.py`: a 60-second offline walkthrough that prints what really left the machine; CI runs it.
- More common first names (Dana, Ada, Linus and others) are caught by the rules without the local model.
- Custom rules in config.json for your own patterns (ticket IDs, internal hosts, customer numbers), with their own placeholder type and an optional owning identity so they are flagged across identities.

Fixes from a real run with Ollama on Windows
- `tests/test_e2e.py` picks free ports and its own config, so it passes with Ollama or an airlock proxy already running.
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
