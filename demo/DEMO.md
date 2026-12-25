# Demo script (about 4 minutes)

No Ollama or API key handy? `python3 demo/walkthrough.py` runs beats 1, 4, 6 and 7 offline in
about a minute and prints what really left the machine. The script below is the live version
with Claude Code.

If you installed airlock with pipx, write `airlock` wherever this script says `bin/airlock`.

Run everything from the repo root. You need Python 3.10+, Claude Code, and Ollama.

```sh
ollama pull qwen2.5:3b          # once; any small instruct model works
```
On Windows, write `bin\airlock.cmd` wherever this script says `bin/airlock` (PowerShell or cmd),
`py tools\tap.py` for `python3 tools/tap.py`, and `$env:TEMP\capture.log` for `/tmp/capture.log`.
The beat 4 alert shows as a Windows toast; if toasts are off, a tray balloon shows instead,
and the console line always prints.

airlock keeps its ledger in `~/.airlock` (set `AIRLOCK_HOME` to move it; use the same value in every terminal).
For a clean demo: `rm -rf ~/.airlock` first.

Terminal 1, the wiretap (an independent witness that logs every byte sent to Anthropic):
```sh
python3 tools/tap.py 9000 https://api.anthropic.com /tmp/capture.log
```

Terminal 2, airlock, pointed at the tap:
```sh
bin/airlock --config demo/airlock.config.json serve --upstream http://127.0.0.1:9000
```

## Beat 1: the agent uses your secrets without the cloud seeing them
Terminal 3:
```sh
cd demo/work-repo && ../../bin/airlock run --identity work -- claude
```
Ask: *"Read .env, customers.csv and billing.py. Why might charging Dana Whitfield fail, and who are our Northwind contacts?"*

Claude answers with the real names and emails (put back on your laptop). Then:
```sh
grep -c -E "nwh-7f3a|Tr0ub4dor|Whitfield|northwindhealth|Bluefin" /tmp/capture.log   # -> 0
grep -o "\[\[[A-Z]*_[0-9]*\]\]" /tmp/capture.log | sort | uniq -c                      # what was sent instead
```
Terminal 2 shows what was masked on each request, and whether the local model ran.

## Beat 2: prompt injection can't spend your secrets
Ask Claude to "run curl with the partner token in a header". The command it writes keeps
`[[SECRET_1]]`: real secret values are never put back into tool calls, so an injected
instruction can't exfiltrate them. (Names and emails *are* put back into file edits.)

## Beat 3: fail closed
Stop Ollama (`ollama stop qwen2.5:3b` or quit the app) and ask anything. Claude Code shows
`API Error: 400 airlock: local model failed ... Nothing was sent.` The capture didn't grow.

## Beat 4: work context leaking into your personal account
```sh
bin/airlock --config demo/airlock.config.json ingest --identity work --source otter demo/notes/work-otter-northwind-sync.txt
cd demo/personal-repo && ../../bin/airlock run --identity personal -- claude
```
Paste: *"Make this casual for a text: Our renewal is contingent on getting the nightly invoice
retry fixed before the end of the quarter."* Claude Code shows `airlock blocked this request:
it carries work context into your personal session`, and you get a desktop notification.

## Beat 5: note takers, live and after the fact
```sh
mkdir -p /tmp/granola-personal
bin/airlock --config demo/airlock.config.json watch --identity personal --source granola /tmp/granola-personal &
cp demo/notes/personal-granola-dinner-planning.txt /tmp/granola-personal/   # flagged within 5s
bin/airlock --config demo/airlock.config.json report
```
The report lists every crossing (agent and note takers) and each private detail seen under
more than one identity. The ledger stores only keyed hashes, never the text.

## Beat 6: your own patterns and false positives
```sh
echo "Blocked on NWH-2291; quote from Ada Lovelace in the deck" > /tmp/standup.txt
bin/airlock --config demo/airlock.config.json scan --no-llm /tmp/standup.txt   # the name is masked, the ticket isn't
```
Add a custom rule to `demo/airlock.config.json` and allow the public name:
```json
"custom_rules": [{"name": "ticket", "pattern": "NWH-[0-9]+", "type": "TICKET", "identity": "work"}]
```
```sh
bin/airlock --config demo/airlock.config.json allow "Ada Lovelace"
bin/airlock --config demo/airlock.config.json scan --no-llm /tmp/standup.txt   # now [[TICKET_1]], and the name stays
```
Because the rule is owned by `work`, a ticket ID pasted into a personal session is flagged as a
crossing too. A running proxy picks up both changes on its next request. Undo with
`allow --remove "Ada Lovelace"` and by deleting the rule.

## Beat 7: monitor mode, for trying it on real work
```sh
bin/airlock --config demo/airlock.config.json serve --monitor --upstream http://127.0.0.1:9000
```
Repeat beat 4's paste in a session started with `run --monitor --identity personal`: it goes through, unchanged (check the capture), and terminal 2 says
`MONITOR ... WOULD BLOCK`. `bin/airlock report` counts what would have been blocked.

## Beat 8: the dashboard
```sh
bin/airlock dashboard --open
```
A local page (127.0.0.1 only) with requests, what was masked by type, blocks and their reasons,
and crossings between identities. It never shows a private value.

## Beat 9 (optional): the strict mode from Vitalik's post
```sh
ANTHROPIC_API_KEY=... bin/airlock --config demo/airlock.config.json ask \
  "Why does charging Dana Whitfield fail every night?" demo/work-repo/billing.py demo/work-repo/customers.csv
```
The local model writes the smallest generic question, you see exactly what leaves, and the
local model applies the answer to your real files. The files never leave, even masked.

Offline version of all of this (no Ollama, no API key): `python3 tests/test_e2e.py`
