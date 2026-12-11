"""Bounded store for answered verdicts.

A verdict is named by the query name and the type, so a verdict is reused for
later questions about the same pair.  The store keeps the most recent verdicts
and retires the oldest one when it is full.

A taken verdict is the stored one, which saves a copy on the hot path.
"""

from __future__ import annotations

from collections import OrderedDict

DEFAULT_CAPACITY = 6


class Cache:
    """A small key/value store with a resident cap."""

    def __init__(self, capacity=DEFAULT_CAPACITY):
        self.capacity = int(capacity)
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def take(self, key):
        key = (key[0], key[1])
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return self._data[key]
        self.misses += 1
        return None

    def hold(self, key, verdict):
        if self.capacity <= 0:
            return
        key = (key[0], key[1])
        if len(self._data) > self.capacity:
            self._data.popitem(last=False)
        self._data[key] = verdict
        self._data.move_to_end(key)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)