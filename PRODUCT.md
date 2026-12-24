# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Python proxy (`airlock/`, stdlib only, unchanged). Dashboard: T3 stack (create-t3-app: Next.js, TypeScript, tRPC, Tailwind) in `ui/`, chosen by the user, who wants T3 for everything they build. No database and no auth: the dashboard reads airlock's own files and runs on localhost only.

## Users

One person: the developer running airlock on their own laptop, beside Claude Code, day to day. They keep the dashboard open as a quiet monitor and come to it to check that the filter is up, see what was masked or blocked, and change settings. Not built for stage demos.

## Product Purpose

airlock is a local proxy between Claude Code and Anthropic. It swaps private details (secrets, emails, names, customer data) for placeholders like `[[EMAIL_1]]` before anything leaves the laptop, puts real values back into answers locally, refuses requests when something breaks (fail closed), and keeps `work` and `personal` identities apart by blocking or flagging context that crosses between them.

The dashboard makes that machinery visible and controllable: is the proxy up, is the local model up, what happened on each request, which crossings were caught, and what the configuration is. Success: the user trusts what airlock is doing without reading terminal logs, and can change it without hand-editing JSON.

## Positioning

The interface to a privacy tool that itself never sees private values. The audit log and ledger hold counts, placeholder names and keyed hashes, never raw values, and the dashboard must keep it that way: it shows what was protected without re-exposing it.

## Operating Context

- Proxy: `bin/airlock serve` (or `bin\airlock.cmd` on Windows) on 127.0.0.1:8787; Claude Code is started through `bin/airlock run --identity <name> -- claude`.
- Local model: Ollama on 127.0.0.1:11434, default `qwen2.5:3b`.
- Data home: `~/.airlock` (override `AIRLOCK_HOME`): `config.json`, `audit.jsonl` (one line per request: identity, counts by type, placeholders, local_model used, blocked reason), `ledger.db` (sqlite: `entities`, `shingles`, `events`).
- Note-taker exports (Otter, Granola, Fireflies) are ingested with `airlock ingest --identity X --source Y files...`.
- Primary machine is Windows 11; must also work on macOS/Linux.

## Capabilities and Constraints

v1 is full control:
- watch: proxy and Ollama status, live request feed, cross-identity events, details seen under more than one identity, totals;
- configure: identities (folders, denylist terms, account emails), default identity, block or warn on crossings, fail closed, local model, images;
- operate: start and stop a proxy the dashboard launches, load and unload the Ollama model, ingest note-taker exports.

Constraints: bind to localhost only and refuse other Host headers (a local server that starts processes must not be reachable by other sites); never display raw private values beyond what the user typed into config themselves; config changes apply after a proxy restart.

## Product Principles

1. Trust at a glance: up, down and blocked must be unmistakable in under a second.
2. Show the protection, not the secret: placeholders, types and counts, never values.
3. Fail closed in the UI too: when something is unknown, say so; never show stale data as live.
4. Quiet by default: it sits open all day; only crossings and failures ask for attention.
