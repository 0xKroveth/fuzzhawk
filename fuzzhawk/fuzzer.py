"""The asyncio fuzzing engine: target templating, auto-calibration, filtering.

A target is either a URL containing the `FUZZ` marker (substituted per payload)
or a base URL (payloads are appended as path segments). Before the run the
engine calibrates against a random, almost-certainly-absent payload to learn the
target's "not found" fingerprint, so soft-404 / wildcard catch-alls are filtered
out automatically.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote

from .client import Response, fetch

MARKER = "FUZZ"


@dataclass
class Hit:
    payload: str
    url: str
    status: int
    length: int
    words: int
    lines: int
    location: str = ""
    elapsed_ms: int = 0


@dataclass
class FuzzResult:
    target: str
    hits: list[Hit] = field(default_factory=list)
    requests_sent: int = 0
    errors: int = 0
    filtered: int = 0
    duration: float = 0.0
    calibrated: str = ""      # human note about auto-calibration

    @property
    def found(self) -> int:
        return len(self.hits)


@dataclass
class _Baseline:
    status: int
    length: int
    active: bool = False      # True when the target answers random paths (catch-all)


class Fuzzer:
    def __init__(self, target: str, words: list[str], *,
                 method: str = "GET", extensions: list[str] | None = None,
                 headers: dict[str, str] | None = None, timeout: float = 10.0,
                 concurrency: int = 40, match_codes: set[int] | None = None,
                 hide_codes: set[int] | None = None, follow_redirects: bool = False,
                 read_limit: int = 131072) -> None:
        self.target = target
        self.words = words
        self.method = method.upper()
        self.extensions = extensions or []
        self.headers = headers or {}
        self.timeout = timeout
        self.concurrency = concurrency
        self.match_codes = match_codes
        self.hide_codes = hide_codes if hide_codes is not None else {404}
        self.follow_redirects = follow_redirects
        self.read_limit = read_limit
        self._templated = MARKER in target

    # -- target construction ------------------------------------------
    def build_url(self, payload: str) -> str:
        if self._templated:
            return self.target.replace(MARKER, quote(payload, safe="/._-~"))
        base = self.target if self.target.endswith("/") else self.target + "/"
        return base + quote(payload, safe="/._-~")

    def _payloads(self) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for w in self.words:
            for variant in (w, *(w + e for e in self.extensions)):
                if variant not in seen:
                    seen.add(variant)
                    out.append(variant)
        return out

    # -- filtering -----------------------------------------------------
    def _keep(self, resp: Response, base: _Baseline) -> bool:
        if self.match_codes is not None:
            return resp.status in self.match_codes
        if resp.status in self.hide_codes:
            return False
        if base.active and resp.status == base.status and resp.length == base.length:
            return False      # matches the catch-all / soft-404 fingerprint
        return True

    # -- probes --------------------------------------------------------
    async def _one(self, sem: asyncio.Semaphore, payload: str) -> tuple[str, Response]:
        async with sem:
            url = self.build_url(payload)
            resp = await fetch(url, method=self.method, headers=self.headers,
                               timeout=self.timeout, read_limit=self.read_limit)
            return url, resp

    async def _calibrate(self) -> _Baseline:
        probe = f"fuzzhawk-{secrets.token_hex(6)}-404"
        _, resp = await self._one(asyncio.Semaphore(1), probe)
        if resp.ok_transport and resp.status not in (404,) and resp.status < 500:
            return _Baseline(resp.status, resp.length, active=True)
        return _Baseline(resp.status, resp.length, active=False)

    # -- orchestration -------------------------------------------------
    async def _run(self, progress: Callable[[str], None] | None) -> FuzzResult:
        result = FuzzResult(target=self.target)
        start = time.monotonic()

        base = await self._calibrate()
        if base.active:
            result.calibrated = (f"catch-all detected (status {base.status}, "
                                 f"{base.length} B) — auto-filtering matches")
        else:
            result.calibrated = f"baseline status {base.status or 'n/a'}"
        if progress:
            progress(result.calibrated)

        payloads = self._payloads()
        sem = asyncio.Semaphore(self.concurrency)
        done = 0

        tasks = [asyncio.ensure_future(self._one(sem, p)) for p in payloads]
        for fut in asyncio.as_completed(tasks):
            url, resp = await fut
            done += 1
            result.requests_sent += 1
            if progress and done % 50 == 0:
                progress(f"{done}/{len(payloads)} requests, {result.found} hits")
            if not resp.ok_transport:
                result.errors += 1
                continue
            if not self._keep(resp, base):
                result.filtered += 1
                continue
            # recover the payload from the url for display
            disp = url[len(self.build_url("")):] if not self._templated else url
            result.hits.append(Hit(
                payload=disp or "/", url=url, status=resp.status,
                length=resp.length, words=resp.words, lines=resp.lines,
                location=resp.location, elapsed_ms=resp.elapsed_ms))

        result.hits.sort(key=lambda h: (h.status, h.payload))
        result.duration = time.monotonic() - start
        return result

    def run(self, progress: Callable[[str], None] | None = None) -> FuzzResult:
        return asyncio.run(self._run(progress))
