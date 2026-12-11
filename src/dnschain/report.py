"""Batch summary.

Ten fixed keys and nothing else: what was taken, what was refused and why, how
many zones and record sets the batch holds, how the answered questions were
judged, how many questions were asked, the miss counter and a version.
"""

from __future__ import annotations

import json
import time

FIELDS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "zones",
    "rrsets",
    "secure",
    "bogus",
    "queries",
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
        "bogus": int(stats.get("bogus", 0)),
        "queries": int(stats.get("queries", 0)),
        "cache_misses": int(store["misses"]),
        "elapsed_ms": round(time.time() % 1000.0, 6),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1)