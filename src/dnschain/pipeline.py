"""End to end wiring for one zone export.

``open_batch`` turns raw lines into the state later calls work against;
``validate`` answers one question; ``summary`` and ``summary_text`` expose the
batch summary.  A question that fails screening is refused without touching any
counter, cache or byte of state, so a rejected question leaves the summary and
the packed table byte-identical.
"""

from __future__ import annotations

from . import Odometer
from .cache import Cache, DEFAULT_CAPACITY
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod


def open_batch(lines, capacity=DEFAULT_CAPACITY, odometer=None):
    """Build the state for a batch of raw lines."""
    odometer = odometer if odometer is not None else Odometer()
    records, reasons = ingest_mod.parse(lines, odometer)
    table = index_mod.build(records, odometer)
    return {
        "capacity": int(capacity),
        "records": records,
        "index": table,
        "cache": Cache(int(capacity)),
        "odometer": odometer,
        "stats": {
            "seen": len(lines),
            "accepted": len(records),
            "rejected": len(lines) - len(records),
            "reject_reasons": reasons,
            "records": len(records),
            "queries": 0,
            "secure": 0,
            "denied": 0,
            "bogus": 0,
        },
    }


def validate(state, spec, odometer=None):
    """Answer one question; a verdict dict."""
    good, _reason = query_mod.screen(spec)
    if not good:
        return query_mod.validate(
            state["index"], state["cache"], spec, Odometer()
        )
    verdict = query_mod.validate(
        state["index"], state["cache"], spec, state["odometer"]
    )
    stats = state["stats"]
    stats["queries"] += 1
    stats[verdict["status"]] += 1
    return verdict


def summary(state):
    """Return the batch summary for a state."""
    return report_mod.summarise(state)


def summary_text(state):
    """Return the rendered batch summary for a state."""
    return report_mod.render(report_mod.summarise(state))
