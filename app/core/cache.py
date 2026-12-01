"""Thread-safe bounded LRU TTL cache for hot non-sensitive public read responses."""

from __future__ import annotations

import time
from collections import OrderedDict
from threading import Lock
from typing import Any


class TtlResponseCache:
    """Fixed-capacity in-process TTL cache preventing DB stampedes on hot public endpoints."""

    def __init__(self, *, max_entries: int = 512) -> None:
        self._max_entries = max(16, int(max_entries))
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = Lock()

    def get(self, key: str) -> Any | None:
        """Return cached value when present and unexpired, else None."""
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                return None
            expires_at, val = item
            if now >= expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return val

    def set(self, key: str, value: Any, *, ttl_seconds: int) -> None:
        """Store entry with positive TTL; zero TTL disables caching without error."""
        if ttl_seconds <= 0:
            return
        expires_at = time.monotonic() + float(ttl_seconds)
        with self._lock:
            self._store[key] = (expires_at, value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def invalidate_prefix(self, prefix: str) -> int:
        """Remove all cached entries matching a prefix (e.g. 'ads:' or 'platform:')."""
        with self._lock:
            victims = [k for k in self._store if k.startswith(prefix)]
            for k in victims:
                del self._store[k]
            return len(victims)

    def clear(self) -> None:
        """Clear entire public cache."""
        with self._lock:
            self._store.clear()


public_response_cache = TtlResponseCache(max_entries=512)
