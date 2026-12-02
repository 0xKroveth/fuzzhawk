"""Response matchers and filters, ffuf-style.

A `Sieve` decides whether a response is a *hit*. Two layers:

- **match** sets (``--match-*``): if any matcher is defined, a response must
  satisfy *every* defined matcher to pass. Matchers are a whitelist.
- **filter** sets (``--filter-*``): a response matching *any* filter is dropped.
  Filters are a blacklist and win over matches.

When no status matcher/filter is given, ``hide_codes`` (default ``{404}``) acts
as the implicit status filter. Size/words/lines accept exact values, comma
lists, and ``lo-hi`` ranges (e.g. ``0``, ``200,404``, ``100-300``). Regex is
matched against the response body preview.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


def parse_int_set(spec: str | None) -> set[int] | None:
    """Parse '200', '200,301,403', '100-300', or a mix into a set of ints."""
    if not spec:
        return None
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part.lstrip("-") and part.count("-") == 1 and not part.startswith("-"):
            lo, hi = part.split("-", 1)
            out.update(range(int(lo), int(hi) + 1))
        else:
            out.add(int(part))
    return out or None


@dataclass
class Sieve:
    # whitelist (match): all defined must pass
    match_codes: set[int] | None = None
    match_sizes: set[int] | None = None
    match_words: set[int] | None = None
    match_lines: set[int] | None = None
    match_regex: re.Pattern[str] | None = None
    # blacklist (filter): any match drops
    filter_codes: set[int] | None = None
    filter_sizes: set[int] | None = None
    filter_words: set[int] | None = None
    filter_lines: set[int] | None = None
    filter_regex: re.Pattern[str] | None = None
    # implicit status filter when no status matcher/filter given
    hide_codes: set[int] = field(default_factory=lambda: {404})

    @property
    def has_matchers(self) -> bool:
        return any(x is not None for x in (
            self.match_codes, self.match_sizes, self.match_words,
            self.match_lines, self.match_regex))

    def _passes_matchers(self, status: int, size: int, words: int,
                         lines: int, body: str) -> bool:
        if self.match_codes is not None and status not in self.match_codes:
            return False
        if self.match_sizes is not None and size not in self.match_sizes:
            return False
        if self.match_words is not None and words not in self.match_words:
            return False
        if self.match_lines is not None and lines not in self.match_lines:
            return False
        if self.match_regex is not None and not self.match_regex.search(body):
            return False
        return True

    def _hits_filters(self, status: int, size: int, words: int,
                      lines: int, body: str) -> bool:
        if self.filter_codes is not None and status in self.filter_codes:
            return True
        if self.filter_sizes is not None and size in self.filter_sizes:
            return True
        if self.filter_words is not None and words in self.filter_words:
            return True
        if self.filter_lines is not None and lines in self.filter_lines:
            return True
        if self.filter_regex is not None and self.filter_regex.search(body):
            return True
        return False

    def keep(self, status: int, size: int, words: int, lines: int,
             body: str = "") -> bool:
        # blacklist wins
        if self._hits_filters(status, size, words, lines, body):
            return False
        if self.has_matchers:
            return self._passes_matchers(status, size, words, lines, body)
        # no explicit matchers: fall back to the implicit status hide-list
        if self.match_codes is None and self.filter_codes is None:
            if status in self.hide_codes:
                return False
        return True
