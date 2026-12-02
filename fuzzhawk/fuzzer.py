"""The asyncio fuzzing engine.

A target is either a URL containing the `FUZZ` marker (substituted per payload)
or a base URL (payloads are appended as path segments). Features:

- **Robust auto-calibration** — several random probes per base learn the
  "not found" fingerprint (status + size, static or dynamic), so soft-404 /
  wildcard catch-alls are filtered automatically.
- **Recursion** — directories found (redirect-to-slash) are re-fuzzed up to a
  configurable depth (base-URL mode only).
- **Rate limiting & jitter** — a global pacer caps requests/second; an optional
  per-request delay (fixed or random range) spaces them out.
- **Rich filtering** — delegated to a `Sieve` (status/size/words/lines/regex).
- Live callbacks for progress and per-hit reporting.
"""

from __future__ import annotations

import asyncio
import random
import secrets
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from .client import Response, fetch
from .filters import Sieve

MARKER = "FUZZ"
_REDIRECT_CODES = {301, 302, 307, 308}


@dataclass
class Hit:
    payload: str
    url: str
    status: int
    length: int
    words: int
    lines: int
    location: str = ""
    content_type: str = ""
    elapsed_ms: int = 0
    depth: int = 0


@dataclass
class FuzzResult:
    target: str
    hits: list[Hit] = field(default_factory=list)
    requests_sent: int = 0
    errors: int = 0
    filtered: int = 0
    duration: float = 0.0
    calibrated: str = ""
    by_status: Counter[int] = field(default_factory=Counter)

    @property
    def found(self) -> int:
        return len(self.hits)


@dataclass
class _Baseline:
    active: bool = False
    status: int = 0
    lengths: set[int] = field(default_factory=set)
    dynamic: bool = False      # the catch-all body size varies between probes

    def matches(self, resp: Response) -> bool:
        if not self.active or resp.status != self.status:
            return False
        return self.dynamic or resp.length in self.lengths


ProgressCb = Callable[[int, int, int], None]      # done, total, found
HitCb = Callable[[Hit], None]


class Fuzzer:
    def __init__(self, target: str, words: list[str], *,
                 method: str = "GET", extensions: list[str] | None = None,
                 headers: dict[str, str] | None = None, timeout: float = 10.0,
                 concurrency: int = 40, sieve: Sieve | None = None,
                 read_limit: int = 131072, proxy: tuple[str, int] | None = None,
                 retries: int = 0, rate: float = 0.0,
                 delay: tuple[float, float] = (0.0, 0.0),
                 recursion_depth: int = 0, autocalibrate: bool = True) -> None:
        self.target = target
        self.words = words
        self.method = method.upper()
        self.extensions = extensions or []
        self.headers = headers or {}
        self.timeout = timeout
        self.concurrency = concurrency
        self.sieve = sieve or Sieve()
        self.read_limit = read_limit
        self.proxy = proxy
        self.retries = retries
        self.rate = rate
        self.delay = delay
        self.recursion_depth = 0 if MARKER in target else recursion_depth
        self.autocalibrate = autocalibrate
        self._templated = MARKER in target
        # pacer state (initialised inside the running loop)
        self._pace_lock: asyncio.Lock | None = None
        self._next_slot = 0.0

    # -- target construction ------------------------------------------
    def _root_base(self) -> str:
        if self._templated:
            return self.target
        return self.target if self.target.endswith("/") else self.target + "/"

    def build_url(self, base: str, payload: str) -> str:
        if self._templated:
            return self.target.replace(MARKER, quote(payload, safe="/._-~"))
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

    # -- pacing --------------------------------------------------------
    async def _pace(self) -> None:
        if self.rate > 0 and self._pace_lock is not None:
            interval = 1.0 / self.rate
            async with self._pace_lock:
                loop = asyncio.get_running_loop()
                now = loop.time()
                wait = self._next_slot - now
                if wait > 0:
                    await asyncio.sleep(wait)
                self._next_slot = max(now, self._next_slot) + interval
        lo, hi = self.delay
        if hi > 0:
            await asyncio.sleep(random.uniform(lo, hi))

    # -- probes --------------------------------------------------------
    async def _fetch(self, sem: asyncio.Semaphore, base: str,
                     payload: str) -> tuple[str, Response]:
        async with sem:
            await self._pace()
            url = self.build_url(base, payload)
            resp = await fetch(url, method=self.method, headers=self.headers,
                               timeout=self.timeout, read_limit=self.read_limit,
                               proxy=self.proxy, retries=self.retries)
            return url, resp

    async def _calibrate(self, sem: asyncio.Semaphore, base: str) -> _Baseline:
        if not self.autocalibrate:
            return _Baseline()
        probes = [f"fuzzhawk-{secrets.token_hex(6)}" for _ in range(3)]
        if self.extensions:
            probes.append(f"fuzzhawk-{secrets.token_hex(6)}{self.extensions[0]}")
        results = await asyncio.gather(*[self._fetch(sem, base, p) for p in probes])
        resps = [r for _, r in results if r.ok_transport]
        if not resps:
            return _Baseline()
        statuses = {r.status for r in resps}
        if len(statuses) == 1 and resps[0].status != 404 and resps[0].status < 500:
            lengths = {r.length for r in resps}
            return _Baseline(active=True, status=resps[0].status,
                             lengths=lengths, dynamic=len(lengths) > 1)
        return _Baseline()

    # -- recursion helper ---------------------------------------------
    def _dir_of(self, url: str, rel: str, resp: Response) -> str | None:
        """Return the normalised directory URL if this hit looks like a dir."""
        is_dir = rel.endswith("/") or (
            resp.status in _REDIRECT_CODES and resp.location.endswith("/"))
        if not is_dir or not rel:
            return None
        return url if url.endswith("/") else url + "/"

    # -- orchestration -------------------------------------------------
    async def _run(self, on_progress: ProgressCb | None,
                   on_hit: HitCb | None) -> FuzzResult:
        result = FuzzResult(target=self.target)
        start = time.monotonic()
        self._pace_lock = asyncio.Lock()
        self._next_slot = asyncio.get_running_loop().time()

        payloads = self._payloads()
        sem = asyncio.Semaphore(self.concurrency)
        root = self._root_base()
        queue: list[tuple[str, str, int]] = [(root, "", 0)]   # base, label, depth
        seen_bases = {root}
        total = len(payloads)
        done = 0
        calib_notes: list[str] = []

        while queue:
            base, label, depth = queue.pop(0)
            baseline = await self._calibrate(sem, base)
            if baseline.active and depth == 0:
                kind = "dynamic" if baseline.dynamic else f"{sorted(baseline.lengths)} B"
                calib_notes.append(
                    f"catch-all status {baseline.status} ({kind}) — auto-filtered")

            tasks = [asyncio.ensure_future(self._fetch(sem, base, p)) for p in payloads]
            for fut in asyncio.as_completed(tasks):
                url, resp = await fut
                done += 1
                result.requests_sent += 1
                if on_progress:
                    on_progress(done, total, result.found)
                if not resp.ok_transport:
                    result.errors += 1
                    continue
                result.by_status[resp.status] += 1

                keep = self.sieve.keep(resp.status, resp.length, resp.words,
                                       resp.lines, resp.body)
                if keep and not self.sieve.has_matchers and baseline.matches(resp):
                    keep = False
                if not keep:
                    result.filtered += 1
                    continue

                # recover the payload from the url for display
                if self._templated:
                    disp = url
                else:
                    disp = label + url[len(base):]
                hit = Hit(payload=disp or "/", url=url, status=resp.status,
                          length=resp.length, words=resp.words, lines=resp.lines,
                          location=resp.location, content_type=resp.content_type,
                          elapsed_ms=resp.elapsed_ms, depth=depth)
                result.hits.append(hit)
                if on_hit:
                    on_hit(hit)

                # recursion: queue newly found directories
                if depth < self.recursion_depth:
                    rel = url[len(base):]
                    dir_url = self._dir_of(url, rel, resp)
                    if dir_url and dir_url not in seen_bases:
                        seen_bases.add(dir_url)
                        new_label = dir_url[len(root):]
                        queue.append((dir_url, new_label, depth + 1))
                        total += len(payloads)
                        if on_progress:
                            on_progress(done, total, result.found)

        result.calibrated = "; ".join(calib_notes) or "no catch-all detected"
        result.hits.sort(key=lambda h: (h.depth, h.status, h.payload))
        result.duration = time.monotonic() - start
        return result

    def run(self, on_progress: ProgressCb | None = None,
            on_hit: HitCb | None = None) -> FuzzResult:
        return asyncio.run(self._run(on_progress, on_hit))
