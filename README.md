# FuzzHawk — by 0xKroveth

An interactive **web content & parameter fuzzer** written in Python: point it at
a target, give it a wordlist, and it brute-forces paths (or any `FUZZ` marker)
asynchronously, auto-calibrating against soft-404s so the hits that come back are
real — a focused, ffuf-lite tool for the content-discovery phase of an
**authorized** assessment.

Part of the Hawk toolkit alongside
[VulnHawk](https://github.com/0xKroveth/vulnhawk) (web scanning),
[NetHawk](https://github.com/0xKroveth/nethawk) (network recon), and
[HoneyHawk](https://github.com/0xKroveth/honeyhawk) (honeypot). Built as a
portfolio project: asyncio concurrency, a dependency-free HTTP/HTTPS client,
wildcard calibration, flexible filtering, and clean reporting.

> **Legal.** FuzzHawk sends many HTTP requests to the target you give it.
> Fuzzing applications you do not own or lack written permission to test may be
> illegal. It refuses to run until you confirm authorization. Use it on your own
> apps, labs, and engagements you are authorized for.

## Features

- **Content discovery** — brute-force paths from a wordlist against a base URL.
- **`FUZZ` marker** — put `FUZZ` anywhere in the URL (path *or* query string) to
  fuzz parameters, not just directories: `http://h/search?q=FUZZ`.
- **Auto-calibration** — probes a random path first to learn the target's
  "not found" fingerprint, then filters soft-404 / wildcard catch-alls
  automatically, so you don't drown in false `200`s.
- **Async engine** — `asyncio` requests with a concurrency cap; GET or HEAD.
- **No heavy deps** — the HTTP/HTTPS client is built on raw asyncio streams
  (`rich` is the only dependency); self-signed lab certs are accepted.
- **Extensions** — append `php,html,bak,...` to every word in one pass.
- **Flexible filtering** — show only certain status codes (`--match-codes`) or
  hide some (`--hide-codes`, default `404`); redirect targets are captured.
- **Custom headers** — repeatable `--header 'Name: value'` for auth tokens, etc.
- **Reports** — terminal table plus `report.json` and a purple `report.html`,
  each row showing status, length, words, lines and payload.

## Install

```bash
git clone https://github.com/0xKroveth/fuzzhawk.git
cd fuzzhawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

It's **interactive** — run it and answer the prompts:

```bash
fuzzhawk
```

```
Target URL (http://host/FUZZ or a base URL): http://localhost:8000
Confirm you are authorized to fuzz http://localhost:8000. Type 'yes': yes
Wordlist common (path or 'common'):
```

Reports land in `./fuzzhawk-report/`.

### Skipping the prompts (automation)

| Flag | Purpose |
|------|---------|
| `--url URL` | Target (use `FUZZ` marker or a base URL) |
| `--wordlist PATH` | Wordlist file, or `common` for the built-in |
| `--extensions SPEC` | Append to each word, e.g. `php,html,bak` |
| `--method M` | `GET` (default) or `HEAD` |
| `--match-codes LIST` | Only show these codes, e.g. `200,301,403` |
| `--hide-codes LIST` | Hide these codes (default `404`) |
| `--header 'K: V'` | Extra request header (repeatable) |
| `--follow-redirects` | Record redirect targets |
| `--timeout S` | Per-request timeout (default 10s) |
| `--concurrency N` | Max simultaneous requests (default 40) |
| `--i-am-authorized` | Skip the authorization prompt |
| `--out DIR` | Report output directory |

```bash
# Directory discovery with extensions
fuzzhawk --url http://localhost:8000 --extensions php,html --i-am-authorized

# Parameter fuzzing with the FUZZ marker
fuzzhawk --url 'http://localhost:8000/search?q=FUZZ' --match-codes 200 --i-am-authorized
```

## Architecture

```
fuzzhawk/
├── wordlist.py  built-in common list + file loading + extension parsing
├── client.py    dependency-free asyncio HTTP/HTTPS client (GET/HEAD)
├── fuzzer.py    asyncio engine: templating, calibration, filtering
├── report.py    terminal + JSON + HTML reporting
└── cli.py       interactive prompts + authorization gate
```

## Development

```bash
pip install -e ".[dev]"
pytest        # templating/filtering + an end-to-end fuzz of a real local server
```

## License

MIT — see [LICENSE](LICENSE).
