"""Interactive entry point for FuzzHawk.

Run `fuzzhawk`: it asks for the target URL, confirms you are authorized to fuzz
it, asks which wordlist and how deep to recurse, then fuzzes — streaming hits
live under a progress bar — and reports. Flags can pre-answer the prompts for
automation.
"""

from __future__ import annotations

import argparse
import re
import sys
from urllib.parse import urlsplit

from rich.console import Console
from rich.progress import (BarColumn, Progress, SpinnerColumn, TextColumn,
                           TimeElapsedColumn)

from . import __version__
from .wordlist import load as load_wordlist, parse_extensions
from .filters import Sieve, parse_int_set
from .fuzzer import Fuzzer, Hit, MARKER
from .report import print_terminal, status_style, write_reports

console = Console()
ACCENT = "#a855f7"
BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠴⠒⠋⠉⠉⠉⠉⠉⠙⠒⠦⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⠊⠁⠀⠀⠀⣀⣀⣠⠤⠤⠤⠤⠤⣄⠙⢦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⡥⠴⠒⠊⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀⠈⢧⠀⢳⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⡟⠀⡀⠀⠀⠀⠀⠀⠀⢀⣠⣶⣿⣷⣤⣀⠈⡆⠘⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢷⣸⣿⣿⣶⣤⡀⠀⣴⣿⡟⢉⠀⠀⠀⠉⠀⢸⡀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠁⠀⢀⣩⡛⢿⠉⡍⠛⣷⣾⣿⣷⢤⠴⠷⢄⣇⣿⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡧⢰⣿⣿⣿⠇⠀⣷⠀⠉⠉⠉⠉⠀⠀⠀⠸⢿⠥⢿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡇⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⠀⢀⠀⢹⣦⡼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢧⠀⠀⢀⡀⢠⡀⢛⣁⣬⠆⠉⠉⣱⡿⡍⠀⢸⠛⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣇⢺⣧⣀⣈⣿⣿⣿⣷⣤⣴⣶⡿⣻⠁⠀⣼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠸⡎⢿⠛⠛⠛⣿⣾⣏⣩⠍⠀⡸⠃⠀⣰⡧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⢮⡳⡌⠉⠻⣿⡿⠀⠀⠼⠁⢠⠞⡟⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⢄⠀⠀⣿⣿⠀⠀⢀⡜⠁⠚⠀⣇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡞⠈⠻⣗⠦⠽⠿⠤⠞⠁⠀⠀⠀⠀⣿⢷⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⠞⠁⣇⠀⠀⠈⠳⢄⡀⠀⠀⠀⠀⠀⠀⢀⡟⢸⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⢀⣀⡠⠤⠖⠒⠋⠉⡇⠀⠀⢹⡀⠀⠀⠀⠀⠙⠲⢤⡀⠀⢀⡴⠋⠀⢀⡇⠉⠲⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⣠⠤⠒⠋⠉⠀⠀⠀⠀⠀⠀⢰⣧⠀⠀⠈⣧⠀⠀⠀⠀⠀⠀⠀⡹⠓⠋⠲⡄⠀⠈⣧⠀⠀⠸⡍⠙⠲⠤⣄⣀⠀⠀⠀⠀⠀
⡞⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡿⠀⠀⠀⢻⡳⣄⠀⠀⠀⣠⠞⠀⠀⠀⠀⠘⣆⠀⣾⡄⠀⠀⠹⡄⠀⠀⠀⠈⠉⠒⢤⡀⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠠⡇⠀⠀⠀⠈⣇⠈⢣⡀⣰⢳⡀⠀⠀⠀⢀⡞⠉⠶⠁⢧⠀⠀⠀⢱⡀⠀⠀⠀⠀⠀⠀⢧⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣇⠀⠀⠀⠀⢸⡀⠀⠙⠇⠀⢹⠒⠒⠒⢯⠀⠀⠀⠀⢸⡀⠀⠀⢀⡇⠀⠀⠀⠀⠀⠀⠘⣆
⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠂⠀⠀⠸⠇⠀⠀⠀⠀⠟⠀⠀⠀⠈⠧⠀⠀⠀⠘⠇⠀⠀⠉⠀⠀⠀⠀⠀⠀⠀⠀⠻
⠀⠀⠀⠁⠁⠀⠁⠀⠀⠀⠀⠈⠀⠀⠀⠈⠉⠉⠋⠉⠉⠉⠉⠁⠉⠉⠀⠉⠈⠁⠉⠉⠛⠛⠋⠉⠉⠉⠉⠉⠉⠉⠉⠀⠈⠀⠀
"""

AUTH_NOTICE = ("FuzzHawk sends many HTTP requests to the target you specify. "
               "Fuzzing applications you do not own or lack written permission "
               "to test may be illegal. Only fuzz targets you are authorized to "
               "assess.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fuzzhawk",
                                description="Interactive web content & parameter fuzzer.")
    p.add_argument("--url", help=f"Target URL (use {MARKER} marker, or a base URL).")
    p.add_argument("--wordlist", help="Wordlist path, or 'common' for the built-in.")
    p.add_argument("--extensions", help="Comma list appended to each word, e.g. php,html,bak.")
    p.add_argument("--method", default="GET", help="HTTP method (GET or HEAD).")
    p.add_argument("--header", action="append", default=[],
                   help="Extra request header 'Name: value' (repeatable).")
    # matchers (whitelist)
    p.add_argument("--match-codes", help="Only show these status codes, e.g. 200,301,403.")
    p.add_argument("--match-size", help="Only show these body sizes (exact/list/range).")
    p.add_argument("--match-words", help="Only show these word counts.")
    p.add_argument("--match-lines", help="Only show these line counts.")
    p.add_argument("--match-regex", help="Only show responses whose body matches this regex.")
    # filters (blacklist)
    p.add_argument("--filter-codes", help="Hide these status codes.")
    p.add_argument("--hide-codes", help="Alias of --filter-codes (default 404).")
    p.add_argument("--filter-size", help="Hide these body sizes.")
    p.add_argument("--filter-words", help="Hide these word counts.")
    p.add_argument("--filter-lines", help="Hide these line counts.")
    p.add_argument("--filter-regex", help="Hide responses whose body matches this regex.")
    # engine
    p.add_argument("--recursion-depth", type=int, default=None,
                   help="Recurse into found directories up to this depth (0 = off).")
    p.add_argument("--no-calibrate", action="store_true",
                   help="Disable soft-404 auto-calibration.")
    p.add_argument("--proxy", help="Upstream HTTP proxy for http targets, e.g. http://127.0.0.1:8080.")
    p.add_argument("--retries", type=int, default=0, help="Retries on transient errors.")
    p.add_argument("--rate", type=float, default=0.0, help="Max requests/second (0 = unlimited).")
    p.add_argument("--delay", help="Per-request delay in s: fixed '0.2' or range '0.1-0.5'.")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (s).")
    p.add_argument("--concurrency", type=int, default=40, help="Max simultaneous requests.")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Skip the authorization prompt (automation).")
    p.add_argument("--out", default="fuzzhawk-report", help="Report output directory.")
    p.add_argument("--version", action="version", version=f"FuzzHawk {__version__}")
    return p


def _parse_headers(items: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in items:
        if ":" in raw:
            k, v = raw.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def _parse_delay(spec: str | None) -> tuple[float, float]:
    if not spec:
        return (0.0, 0.0)
    if "-" in spec:
        lo, hi = spec.split("-", 1)
        return (float(lo), float(hi))
    v = float(spec)
    return (v, v)


def _parse_proxy(spec: str | None) -> tuple[str, int] | None:
    if not spec:
        return None
    u = urlsplit(spec if "://" in spec else "http://" + spec)
    return (u.hostname or "127.0.0.1", u.port or 8080)


def _compile(spec: str | None) -> "re.Pattern[str] | None":
    return re.compile(spec) if spec else None


def ask_url(default: str | None) -> str:
    if default:
        return default
    return console.input(f"[{ACCENT}]Target URL[/] "
                         f"(http://host/{MARKER} or a base URL): ").strip()


def ask_authorized(url: str, assumed: bool) -> bool:
    if assumed:
        console.print("[dim]Authorization asserted via --i-am-authorized.[/]")
        return True
    console.print(f"[yellow]{AUTH_NOTICE}[/]")
    ans = console.input(f"Confirm you are authorized to fuzz [bold]{url}[/]. "
                        "Type 'yes': ").strip().lower()
    return ans in ("yes", "y")


def ask_wordlist(default: str | None) -> str:
    if default:
        return default
    return console.input("Wordlist [bold]common[/] "
                         "(path or 'common'): ").strip() or "common"


def ask_recursion(default: int | None, templated: bool) -> int:
    if default is not None:
        return default
    if templated:
        return 0
    ans = console.input("Recursion depth [bold]0[/] "
                        "(0 = off, directories re-fuzzed up to N): ").strip()
    try:
        return max(0, int(ans)) if ans else 0
    except ValueError:
        return 0


def _build_sieve(args: argparse.Namespace) -> Sieve:
    hide = args.filter_codes or args.hide_codes
    return Sieve(
        match_codes=parse_int_set(args.match_codes),
        match_sizes=parse_int_set(args.match_size),
        match_words=parse_int_set(args.match_words),
        match_lines=parse_int_set(args.match_lines),
        match_regex=_compile(args.match_regex),
        filter_codes=parse_int_set(hide) if hide else None,
        filter_sizes=parse_int_set(args.filter_size),
        filter_words=parse_int_set(args.filter_words),
        filter_lines=parse_int_set(args.filter_lines),
        filter_regex=_compile(args.filter_regex),
    )


def _live_line(h: Hit) -> str:
    indent = "  " * h.depth + ("└ " if h.depth else "")
    loc = f" [dim]-> {h.location}[/]" if h.location else ""
    ctype = f" [dim]{h.content_type}[/]" if h.content_type else ""
    return (f"[{status_style(h.status)}]{h.status:>3}[/] "
            f"[dim]{h.length:>7}B[/] [{ACCENT}]{indent}{h.payload}[/]{ctype}{loc}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console.print(f"[bold {ACCENT}]{BANNER}[/]")
    console.print(f"[{ACCENT}]  FuzzHawk · web content & parameter fuzzer · by 0xKroveth[/]")
    console.print("[dim]  https://github.com/0xKroveth[/]\n")

    try:
        url = args.url or ask_url(None)
        if not url:
            console.print("[red]No target URL provided. Aborting.[/]")
            return 2
        if "://" not in url:
            url = "http://" + url

        if not ask_authorized(url, args.i_am_authorized):
            console.print("[red]Authorization not confirmed. Aborting.[/]")
            return 1

        words = load_wordlist(ask_wordlist(args.wordlist))
        extensions = parse_extensions(args.extensions)
        depth = ask_recursion(args.recursion_depth, MARKER in url)
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        return 2

    proxy = _parse_proxy(args.proxy)
    if proxy and url.lower().startswith("https"):
        console.print("[yellow]Proxy supports http targets only in this version; "
                      "ignoring --proxy for an https target.[/]")
        proxy = None

    fuzzer = Fuzzer(
        url, words, method=args.method, extensions=extensions,
        headers=_parse_headers(args.header), timeout=args.timeout,
        concurrency=args.concurrency, sieve=_build_sieve(args),
        proxy=proxy, retries=args.retries, rate=args.rate,
        delay=_parse_delay(args.delay), recursion_depth=depth,
        autocalibrate=not args.no_calibrate)

    estimate = len(words) * (1 + len(extensions))
    extras = []
    if depth:
        extras.append(f"recursion depth {depth}")
    if proxy:
        extras.append(f"proxy {proxy[0]}:{proxy[1]}")
    if args.rate:
        extras.append(f"{args.rate:g} req/s")
    note = f" · {', '.join(extras)}" if extras else ""
    console.print(f"\n[{ACCENT}]  fuzzing {url} · ~{estimate} payloads · "
                  f"{args.concurrency} concurrent{note} ...[/]\n")

    columns = (SpinnerColumn(),
               TextColumn("[progress.description]{task.description}"),
               BarColumn(),
               TextColumn("{task.completed}/{task.total}"),
               TextColumn("· [green]{task.fields[found]}[/] hits"),
               TimeElapsedColumn())
    with Progress(*columns, console=console, transient=True) as progress:
        task = progress.add_task("fuzzing", total=estimate, found=0)

        def on_progress(done: int, total: int, found: int) -> None:
            progress.update(task, completed=done, total=total, found=found)

        def on_hit(h: Hit) -> None:
            progress.console.print(_live_line(h))

        result = fuzzer.run(on_progress=on_progress, on_hit=on_hit)

    console.print()
    print_terminal(result, console)
    for path in write_reports(result, args.out):
        console.print(f"[dim]Report written: {path}[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
