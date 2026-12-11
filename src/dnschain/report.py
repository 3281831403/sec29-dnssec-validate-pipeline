"""Batch summary.

Twelve fixed keys and nothing else: what was taken, what was refused and why,
how many zones and record sets the batch holds, how the answered questions were
judged, how many questions were asked, the cache counters and a version.  The
rendering contains no clock data, so the same state always renders to the same
text.
"""

from __future__ import annotations

import json

FIELDS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "zones",
    "rrsets",
    "secure",
    "denied",
    "bogus",
    "queries",
    "cache_hits",
    "cache_misses",
    "version",
)


def summarise(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    index = state["index"]
    store = state["cache"].stats()
    zones = sum(1 for _name, rtype in index["order"] if rtype == "DNSKEY")
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "zones": zones,
        "rrsets": len(index["order"]),
        "secure": int(stats.get("secure", 0)),
        "denied": int(stats.get("denied", 0)),
        "bogus": int(stats.get("bogus", 0)),
        "queries": int(stats.get("queries", 0)),
        "cache_hits": int(store["hits"]),
        "cache_misses": int(store["misses"]),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, sort_keys=True)
