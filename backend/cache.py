"""
Simple in-memory cache with TTL support.
In production, replace with Redis for multi-process sharing and persistence.
"""

import time
from typing import Any, Optional

_cache: dict[str, tuple[Any, float]] = {}


def get_cached(key: str) -> Optional[Any]:
    if key in _cache:
        value, expires_at = _cache[key]
        if time.time() < expires_at:
            return value
        del _cache[key]
    return None


def set_cached(key: str, value: Any, ttl: int = 3600) -> None:
    _cache[key] = (value, time.time() + ttl)


def invalidate(key: str) -> None:
    _cache.pop(key, None)


def clear_all() -> None:
    _cache.clear()


def cache_size() -> int:
    return len(_cache)
