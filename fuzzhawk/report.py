"""Render a FuzzResult to the terminal, JSON and a standalone purple HTML page."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .fuzzer import FuzzResult

ACCENT = "#a855f7"


def _status_style(status: int) -> str:
    if 200 <= status < 300:
        return "green"
    if 300 <= status < 400:
        return "cyan"
    if status in (401, 403):
        return "yellow"
    if status >= 500:
        return "red"
    return "white"


def print_terminal(result: FuzzResult, console: Console) -> None:
    if result.hits:
        table = Table(title=f"[bold]{result.target}[/]", title_justify="left",
                      border_style="grey30")
        table.add_column("Status", width=7)
        table.add_column("Length", justify="right", width=9)
        table.add_column("Words", justify="right", width=7)
        table.add_column("Lines", justify="right", width=6)
        table.add_column("Payload", style=ACCENT, overflow="fold")
        for h in result.hits:
            payload = h.payload
            if h.location:
                payload = f"{payload}  [dim]-> {h.location}[/]"
            table.add_row(
                f"[{_status_style(h.status)}]{h.status}[/]",
                str(h.length), str(h.words), str(h.lines), payload)
        console.print(table)
    else:
        console.print("[dim]No hits after filtering.[/]")
    console.print(
        f"\n[{ACCENT}]{result.found} hit(s)[/], "
        f"{result.requests_sent} requests, {result.filtered} filtered, "
        f"{result.errors} errors, {result.duration:.1f}s")
    if result.calibrated:
        console.print(f"[dim]calibration: {result.calibrated}[/]")


def to_json(result: FuzzResult) -> str:
    return json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": result.target,
        "requests_sent": result.requests_sent,
        "found": result.found,
        "filtered": result.filtered,
        "errors": result.errors,
        "duration_seconds": round(result.duration, 2),
        "calibration": result.calibrated,
        "hits": [
            {"payload": h.payload, "url": h.url, "status": h.status,
             "length": h.length, "words": h.words, "lines": h.lines,
             "location": h.location, "elapsed_ms": h.elapsed_ms}
            for h in result.hits
        ],
    }, indent=2)


def to_html(result: FuzzResult) -> str:
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = "".join(
        f"<tr><td class='st s{h.status // 100}'>{h.status}</td>"
        f"<td class='num'>{h.length}</td><td class='num'>{h.words}</td>"
        f"<td class='num'>{h.lines}</td>"
        f"<td class='pl'>{html.escape(h.payload)}"
        + (f"<span class='mut'> &rarr; {html.escape(h.location)}</span>"
           if h.location else "")
        + "</td></tr>"
        for h in result.hits
    ) or "<tr><td colspan='5' class='mut'>No hits after filtering.</td></tr>"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FuzzHawk report</title><style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}
body{{margin:0;font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6}}
header{{padding:2rem;background:#161a22;border-bottom:2px solid {ACCENT}}}
h1{{margin:0 0 .3rem;font-size:1.5rem}}h1 span{{color:{ACCENT}}}
.by{{color:{ACCENT};font-size:.85rem}}.by a{{color:#c084fc;text-decoration:none}}
.meta{{color:#9aa4b2;font-size:.9rem;margin-top:.4rem}}
.tgt{{color:#c084fc;font-size:.9rem;margin-top:.2rem;word-break:break-all}}
.wrap{{max-width:980px;margin:0 auto;padding:1.5rem 2rem}}
table{{width:100%;border-collapse:collapse;font-size:.88rem;
background:#161a22;border:1px solid #262c38;border-radius:12px;overflow:hidden}}
td,th{{text-align:left;padding:.45rem .7rem;border-bottom:1px solid #262c38}}
th{{color:#9aa4b2}}.num{{text-align:right;color:#9aa4b2;font-variant-numeric:tabular-nums}}
.pl{{color:{ACCENT};word-break:break-all}}.mut{{color:#9aa4b2}}
.st{{font-weight:700}}.s2{{color:#4ade80}}.s3{{color:#38bdf8}}
.s4{{color:#facc15}}.s5{{color:#f87171}}
footer{{text-align:center;color:#6b7280;padding:2rem;font-size:.8rem}}
</style></head><body><header><div class="wrap" style="padding:0">
<h1>Fuzz<span>Hawk</span> report</h1>
<p class="by">by 0xKroveth · <a href="https://github.com/0xKroveth">github.com/0xKroveth</a></p>
<div class="tgt">{html.escape(result.target)}</div>
<div class="meta">{gen} · {result.found} hits · {result.requests_sent} requests ·
{result.filtered} filtered · {result.errors} errors · {result.duration:.1f}s</div>
</div></header><div class="wrap">
<table><thead><tr><th>Status</th><th class="num">Length</th>
<th class="num">Words</th><th class="num">Lines</th><th>Payload</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<footer>Generated by FuzzHawk · For authorized testing only.</footer>
</body></html>"""


def write_reports(result: FuzzResult, out_dir: str = "fuzzhawk-report") -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jp, hp = out / "report.json", out / "report.html"
    jp.write_text(to_json(result), encoding="utf-8")
    hp.write_text(to_html(result), encoding="utf-8")
    return [jp, hp]
