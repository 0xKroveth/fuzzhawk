"""Render a FuzzResult to the terminal, JSON, CSV and a purple HTML page."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .fuzzer import FuzzResult

ACCENT = "#a855f7"


def status_style(status: int) -> str:
    if 200 <= status < 300:
        return "green"
    if 300 <= status < 400:
        return "cyan"
    if status in (401, 403):
        return "yellow"
    if status >= 500:
        return "red"
    return "white"


def _tree_payload(payload: str, depth: int) -> str:
    return ("  " * depth + ("└ " if depth else "") + payload) if depth else payload


def hit_table(result: FuzzResult) -> Table:
    table = Table(title=f"[bold]{result.target}[/]", title_justify="left",
                  border_style="grey30")
    table.add_column("Status", width=7)
    table.add_column("Length", justify="right", width=9)
    table.add_column("Words", justify="right", width=7)
    table.add_column("Lines", justify="right", width=6)
    table.add_column("Type", width=14, overflow="ellipsis")
    table.add_column("Payload", style=ACCENT, overflow="fold")
    for h in result.hits:
        payload = _tree_payload(h.payload, h.depth)
        if h.location:
            payload = f"{payload}  [dim]-> {h.location}[/]"
        table.add_row(
            f"[{status_style(h.status)}]{h.status}[/]",
            str(h.length), str(h.words), str(h.lines),
            h.content_type or "-", payload)
    return table


def print_terminal(result: FuzzResult, console: Console) -> None:
    if result.hits:
        console.print(hit_table(result))
    else:
        console.print("[dim]No hits after filtering.[/]")
    console.print(
        f"\n[{ACCENT}]{result.found} hit(s)[/], "
        f"{result.requests_sent} requests, {result.filtered} filtered, "
        f"{result.errors} errors, {result.duration:.1f}s")
    if result.by_status:
        summary = "  ".join(
            f"[{status_style(s)}]{s}[/]:{n}"
            for s, n in sorted(result.by_status.items()))
        console.print(f"[dim]by status:[/] {summary}")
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
        "by_status": dict(sorted(result.by_status.items())),
        "hits": [
            {"payload": h.payload, "url": h.url, "status": h.status,
             "length": h.length, "words": h.words, "lines": h.lines,
             "content_type": h.content_type, "location": h.location,
             "elapsed_ms": h.elapsed_ms, "depth": h.depth}
            for h in result.hits
        ],
    }, indent=2)


def to_csv(result: FuzzResult) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["status", "length", "words", "lines", "content_type",
                "depth", "payload", "url", "location"])
    for h in result.hits:
        w.writerow([h.status, h.length, h.words, h.lines, h.content_type,
                    h.depth, h.payload, h.url, h.location])
    return out.getvalue()


def to_html(result: FuzzResult) -> str:
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = "".join(
        f"<tr><td class='st s{h.status // 100}'>{h.status}</td>"
        f"<td class='num'>{h.length}</td><td class='num'>{h.words}</td>"
        f"<td class='num'>{h.lines}</td><td class='mut'>{html.escape(h.content_type or '-')}</td>"
        f"<td class='pl' style='padding-left:{0.7 + h.depth * 1.2:.1f}rem'>"
        f"{html.escape(h.payload)}"
        + (f"<span class='mut'> &rarr; {html.escape(h.location)}</span>"
           if h.location else "")
        + "</td></tr>"
        for h in result.hits
    ) or "<tr><td colspan='6' class='mut'>No hits after filtering.</td></tr>"
    chips = "".join(
        f"<span class='chip s{s // 100}'>{s}<b>{n}</b></span>"
        for s, n in sorted(result.by_status.items()))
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
.wrap{{max-width:1040px;margin:0 auto;padding:1.5rem 2rem}}
.chips{{margin:.8rem 0 0;display:flex;gap:.4rem;flex-wrap:wrap}}
.chip{{font-size:.78rem;padding:.15rem .5rem;border-radius:999px;background:#1f2430;
border:1px solid #2b3240}}.chip b{{margin-left:.35rem}}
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
<div class="chips">{chips}</div>
</div></header><div class="wrap">
<table><thead><tr><th>Status</th><th class="num">Length</th>
<th class="num">Words</th><th class="num">Lines</th><th>Type</th><th>Payload</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<footer>Generated by FuzzHawk · For authorized testing only.</footer>
</body></html>"""


def write_reports(result: FuzzResult, out_dir: str = "fuzzhawk-report") -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {
        out / "report.json": to_json(result),
        out / "report.csv": to_csv(result),
        out / "report.html": to_html(result),
    }
    for p, content in paths.items():
        p.write_text(content, encoding="utf-8")
    return list(paths)
