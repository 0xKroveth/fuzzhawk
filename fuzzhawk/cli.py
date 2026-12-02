"""Interactive entry point for FuzzHawk.

Run `fuzzhawk`: it asks for the target URL, confirms you are authorized to fuzz
it, asks which wordlist, then fuzzes and reports. Everything happens after you
launch it — the prompts drive the run. Flags can pre-answer the prompts for
automation.
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from . import __version__
from .wordlist import load as load_wordlist, parse_extensions
from .fuzzer import Fuzzer, MARKER
from .report import print_terminal, write_reports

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
    p.add_argument("--match-codes", help="Only show these status codes, e.g. 200,301,403.")
    p.add_argument("--hide-codes", help="Hide these status codes (default 404).")
    p.add_argument("--header", action="append", default=[],
                   help="Extra request header 'Name: value' (repeatable).")
    p.add_argument("--follow-redirects", action="store_true",
                   help="Record redirect targets (3xx are reported either way).")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (s).")
    p.add_argument("--concurrency", type=int, default=40, help="Max simultaneous requests.")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Skip the authorization prompt (automation).")
    p.add_argument("--out", default="fuzzhawk-report", help="Report output directory.")
    p.add_argument("--version", action="version", version=f"FuzzHawk {__version__}")
    return p


def _parse_codes(spec: str | None) -> set[int] | None:
    if not spec:
        return None
    return {int(x) for x in spec.split(",") if x.strip().isdigit()}


def _parse_headers(items: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in items:
        if ":" in raw:
            k, v = raw.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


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
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1

    if not ask_authorized(url, args.i_am_authorized):
        console.print("[red]Authorization not confirmed. Aborting.[/]")
        return 1

    try:
        words = load_wordlist(ask_wordlist(args.wordlist))
        extensions = parse_extensions(args.extensions)
        match_codes = _parse_codes(args.match_codes)
        hide_codes = _parse_codes(args.hide_codes)
    except ValueError as e:
        console.print(f"[red]{e}[/]")
        return 2

    fuzzer = Fuzzer(
        url, words, method=args.method, extensions=extensions,
        headers=_parse_headers(args.header), timeout=args.timeout,
        concurrency=args.concurrency, match_codes=match_codes,
        hide_codes=hide_codes, follow_redirects=args.follow_redirects)

    total = len(words) * (1 + len(extensions))
    console.print(f"\n[{ACCENT}]  fuzzing {url} · ~{total} payloads · "
                  f"{args.concurrency} concurrent ...[/]")
    with console.status("working", spinner="dots"):
        result = fuzzer.run(progress=lambda m: console.log(f"[dim]{m}[/]"))

    console.print()
    print_terminal(result, console)
    for path in write_reports(result, args.out):
        console.print(f"[dim]Report written: {path}[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
