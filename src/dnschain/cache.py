"""Bounded store for answered chain facts.

A fact is named by the query name and the type, exactly as the pipeline
contract requires: chain membership and signature material do not depend on the
moment a question is judged, so one fact serves every ``at`` and the caller
applies the stored validity window itself.  The store keeps the most recent
facts and retires the oldest one when it is full.

A taken fact is a fresh copy, so a caller that mutates the returned path or any
other field cannot poison the stored fact nor the next question's reply.
"""

from __future__ import annotations

from collections import OrderedDict

DEFAULT_CAPACITY = 6


def _copy(value):
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy(item) for item in value]
    return value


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
            return _copy(self._data[key])
        self.misses += 1
        return None

    def hold(self, key, value):
        if self.capacity <= 0:
            return
        key = (key[0], key[1])
        while len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = _copy(value)
        self._data.move_to_end(key)

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)
