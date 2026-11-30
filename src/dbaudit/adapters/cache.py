"""CachedVulnerabilitySource: a decorator that adds a TTL cache to any VulnerabilitySource.

A scan reads the feed once per engine instead of once per instance, and a long-running
process (the agent, a scheduled `watch`) reads it again when the TTL expires. Failures are
never cached and stale data is never served: FeedUnavailable propagates, and the next call
tries the feed again.
"""
from __future__ import annotations

import time
from collections.abc import Callable

from dbaudit.domain.models import Advisory
from dbaudit.domain.ports import VulnerabilitySource


class CachedVulnerabilitySource:
    def __init__(self, inner: VulnerabilitySource, ttl_seconds: float,
                 clock: Callable[[], float] = time.monotonic):
        self._inner = inner
        self._ttl = ttl_seconds
        self._clock = clock
        self._entries: dict[str, tuple[float, list[Advisory]]] = {}  # engine -> (read at, advisories)

    def advisories(self, engine: str) -> list[Advisory]:
        now = self._clock()
        entry = self._entries.get(engine)
        if entry is None or now - entry[0] >= self._ttl:
            entry = (now, self._inner.advisories(engine))  # if this raises, nothing is stored
            self._entries[engine] = entry
        return list(entry[1])  # a copy: callers can't change what is cached
