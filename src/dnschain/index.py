"""Record set table.

Records are folded by the pair (owner name, type).  The data of a set is kept in
the order it arrived, because the export is already sorted, and the ttl of a set
is the shortest ttl of its members.

The packed form is a JSON document with one row per set.
"""

from __future__ import annotations

import json
import time

from . import Odometer

PACK_TAG = "dnssec-chain/1"


def build(records, odometer=None):
    """Fold records into resource record sets."""
    odometer = odometer if odometer is not None else Odometer()
    grouped = {}
    for record in records:
        odometer.tick(1)
        if record["rtype"] == "DS":
            continue
        grouped.setdefault((record["name"], record["rtype"]), []).append(record)

    rrsets = {}
    for (name, rtype), members in grouped.items():
        odometer.tick(len(members))
        rrsets[(name, rtype)] = {
            "ttl": min(member["ttl"] for member in members),
            "rdata": [member["rdata"] for member in members],
        }
    return {"rrsets": rrsets, "order": sorted(rrsets)}


def lookup(index, name, rtype):
    """Return ``(ttl, rdata)`` for one set, or ``None``."""
    return index["rrsets"].get((name, rtype))


def pack(index):
    """Write the table out as bytes."""
    rows = []
    for name, rtype in index["order"]:
        entry = index["rrsets"][(name, rtype)]
        rows.append([name, rtype, entry["ttl"], entry["rdata"]])
    payload = {"k": PACK_TAG, "r": rows, "t": round(time.time(), 6)}
    return json.dumps(payload, indent=1).encode("utf-8")


def unpack(data):
    """Rebuild a table from :func:`pack` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("k") != PACK_TAG:
        raise ValueError("unknown zone payload")
    rrsets = {}
    order = []
    for name, rtype, ttl, rdata in payload["r"]:
        rrsets[(name, rtype)] = {"ttl": int(ttl), "rdata": list(rdata)}
        order.append((name, rtype))
    return {"rrsets": rrsets, "order": sorted(order)}