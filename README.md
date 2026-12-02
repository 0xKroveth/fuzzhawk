# FuzzHawk — by 0xKroveth

An interactive, **recursive web content & parameter fuzzer** written in Python:
point it at a target, give it a wordlist, and it brute-forces paths (or any
`FUZZ` marker) asynchronously — auto-calibrating against soft-404s, descending
into discovered directories, and streaming hits live — so what comes back is
real. A focused, `ffuf`/`feroxbuster`-lite tool for the content-discovery phase
of an **authorized** assessment.

Part of the Hawk toolkit alongside
[VulnHawk](https://github.com/0xKroveth/vulnhawk) (web scanning),
[NetHawk](https://github.com/0xKroveth/nethawk) (network recon), and
[HoneyHawk](https://github.com/0xKroveth/honeyhawk) (honeypot). Built as a
portfolio project: asyncio concurrency, a dependency-free HTTP/HTTPS client,
recursion, wildcard calibration, rich filtering, rate limiting, and clean
reporting.

> **Legal.** FuzzHawk sends many HTTP requests to the target you give it.
> Fuzzing applications you do not own or lack written permission to test may be
> illegal. It refuses to run until you confirm authorization. Use it on your own
> apps, labs, and engagements you are authorized for.

## Features

- **Content discovery** — brute-force paths from a wordlist against a base URL.
- **`FUZZ` marker** — put `FUZZ` anywhere in the URL (path *or* query string) to
  fuzz parameters, not just directories: `http://h/search?q=FUZZ`.
- **Recursion** — directories found (redirect-to-slash) are automatically
  re-fuzzed up to a configurable depth, rendered as an indented tree.
- **Robust auto-calibration** — several random probes per base learn the
  target's "not found" fingerprint (status + size, *static or dynamic*), then
  filter soft-404 / wildcard catch-alls automatically — even ones whose body
  size changes on every request.
- **Live output** — hits stream in real time under a progress bar (requests,
  hit count, elapsed), colour-coded by status class.
- **Rich filtering** — match/hide by status, body size, word count, line count
  and body **regex** (`--match-*` / `--filter-*`), ffuf-style.
- **Rate limiting & jitter** — cap requests/second (`--rate`) and add a fixed or
  random per-request delay (`--delay`) to stay polite or evade crude throttling.
- **Proxy** — route `http://` traffic through Burp or any upstream HTTP proxy
  (`--proxy`); transient errors are retried (`--retries`).
- **No heavy deps** — the HTTP/HTTPS client is built on raw asyncio streams
  (`rich` is the only dependency); self-signed lab certs are accepted.
- **Reports** — terminal table plus `report.json`, `report.csv`, and a purple
  `report.html`, each row showing status, length, words, lines, content-type and
  the (tree-indented) payload, with a per-status-code summary.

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
Recursion depth 0 (0 = off, directories re-fuzzed up to N): 2
```

Reports land in `./fuzzhawk-report/`.

### Flags (automation)

| Flag | Purpose |
|------|---------|
| `--url URL` | Target (use `FUZZ` marker or a base URL) |
| `--wordlist PATH` | Wordlist file, or `common` for the built-in |
| `--extensions SPEC` | Append to each word, e.g. `php,html,bak` |
| `--method M` | `GET` (default) or `HEAD` |
| `--header 'K: V'` | Extra request header (repeatable) |
| `--recursion-depth N` | Recurse into found directories up to depth N |
| `--match-codes` / `--match-size` / `--match-words` / `--match-lines` / `--match-regex` | Whitelist: show only matching responses |
| `--filter-codes` / `--filter-size` / `--filter-words` / `--filter-lines` / `--filter-regex` | Blacklist: hide matching responses (`--hide-codes` alias; default `404`) |
| `--no-calibrate` | Disable soft-404 auto-calibration |
| `--proxy URL` | Upstream HTTP proxy for http targets (e.g. Burp `http://127.0.0.1:8080`) |
| `--retries N` | Retries on transient transport errors |
| `--rate R` | Max requests/second (0 = unlimited) |
| `--delay S` | Per-request delay: fixed `0.2` or range `0.1-0.5` |
| `--timeout S` | Per-request timeout (default 10s) |
| `--concurrency N` | Max simultaneous requests (default 40) |
| `--i-am-authorized` | Skip the authorization prompt |
| `--out DIR` | Report output directory |

Values for size/words/lines accept exact numbers, comma lists, and `lo-hi`
ranges (e.g. `0`, `200,404`, `100-300`).

```bash
# Recursive discovery with extensions, through Burp, 50 req/s
fuzzhawk --url http://localhost:8000 --extensions php,html \
         --recursion-depth 2 --proxy http://127.0.0.1:8080 --rate 50 \
         --i-am-authorized

# Parameter fuzzing: only 200s whose body lacks the word "error"
fuzzhawk --url 'http://localhost:8000/search?q=FUZZ' \
         --match-codes 200 --filter-regex error --i-am-authorized
```

## Architecture

```
fuzzhawk/
├── wordlist.py  built-in common list + file loading + extension parsing
├── client.py    dependency-free asyncio HTTP/HTTPS client (GET/HEAD, proxy, retries)
├── filters.py   Sieve: status/size/words/lines/regex match & filter sets
├── fuzzer.py    asyncio engine: templating, calibration, recursion, rate limiting
├── report.py    terminal + JSON + CSV + HTML reporting
└── cli.py       interactive prompts, authorization gate, live progress bar
```

## Development

```bash
pip install -e ".[dev]"
pytest        # templating, filters, calibration, recursion, proxy + end-to-end fuzz
```

## License

MIT — see [LICENSE](LICENSE).
