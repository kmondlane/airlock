# airlock dashboard

A local dashboard for airlock, built with the T3 stack (Next.js App Router, tRPC, Tailwind, zod).
It shows proxy and local-model status, the request feed, cross-identity events and shared details.
From it you can edit identities and policy, start/stop/restart the proxy, load or unload the Ollama
model, and import note-taker exports.

It reads and writes the same files as the Python proxy (`~/.airlock`, or `AIRLOCK_HOME`):
`config.json`, `audit.jsonl` and `ledger.db` (read-only). It never shows raw private values,
only types, placeholders and fingerprints.

## Run

Needs Node 22.5+ (for `node:sqlite`) and the Python airlock package in the parent folder.

```
cd ui
npm install
npm run dev      # http://127.0.0.1:8790
```

For daily use, build once and run the production server:

```
npm run build
npm start
```

The server binds to 127.0.0.1 only and refuses requests with any other Host header, and
cross-site writes.

## Settings (environment, optional; `.env.local` works)

| Variable | Default | Meaning |
|---|---|---|
| `AIRLOCK_HOME` | `~/.airlock` | airlock's data folder |
| `AIRLOCK_CONFIG` | `$AIRLOCK_HOME/config.json` | config file |
| `AIRLOCK_PORT` | `8787` | proxy port to watch and to start on |
| `AIRLOCK_PYTHON` | `py -3` on Windows, else `python3` | Python used to start the proxy and run imports |
| `AIRLOCK_ROOT` | `..` | folder that holds `airlock/` and `airlock_start.py` |

## Notes

- If `config.json` has something the dashboard can't read, it says what, hides the form and refuses to
  save until you fix the file. `npm test` checks this.
- Config changes apply when the proxy restarts. The dashboard can restart a proxy it started; a
  proxy you started in a terminal has to be restarted there.
- Stop only stops a proxy the dashboard started (tracked in `ui-proxy.json`, log in `ui-proxy.log`). It asks the
  proxy itself for its process id first, so it can't end another program that got an old id.
- The Proxy log page shows two logs: `serve.log`, from proxies that `airlock run` starts, and `ui-proxy.log`,
  from proxies started here. A proxy you start with `airlock serve` prints to its own terminal.
- Crossing acknowledgements live in `ui-state.json`; they don't change the ledger.
