"""DNSSEC chain review pipeline.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "name": str, "rtype": str, "ttl": int, "rdata": str}
    Spec   = {"name": str, "rtype": str, "at": int}
    Verdict = {"ok": bool, "status": str, "reason": str, "ttl": int,
               "path": [str]}

One line is one resource record: ``name<TAB>type<TAB>ttl<TAB>rdata``.  Names are
lower case dotted absolute names without a trailing dot; the empty name is the
root.  Types are ``DNSKEY``, ``DS``, ``RRSIG``, ``A`` and ``NSEC``.

A verdict is ``secure`` when every zone between the root and the queried name
shows a key that the parent's delegation digest endorses and the answer's
signature replays; ``denied`` when the name exists only as a denial record;
``bogus`` otherwise, with a reason.  ``path`` lists the zone keys that were
accepted, from the root down.

Every stage charges abstract work units.  A caller may hand in an
:class:`Odometer`; without one the stage uses a throw-away counter, so
accounting never survives a call.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "Odometer",
    "ANCHOR_KEY",
    "TYPES",
    "STATUSES",
    "key_tag",
    "ds_digest",
    "sig_value",
    "__version__",
]

__version__ = "1"

ANCHOR_KEY = "a0a0a0a0"

TYPES = ("DNSKEY", "DS", "RRSIG", "A", "NSEC")

STATUSES = ("secure", "denied", "bogus")


def key_tag(name, key):
    """Four hex digits naming a key inside one zone."""
    return hashlib.sha256((name + "|" + key).encode("utf-8")).hexdigest()[:4]


def ds_digest(name, tag, key):
    """Sixteen hex digits binding a child key to its parent."""
    material = name + "|" + tag + "|" + key
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def sig_value(covered, name, ttl, rdata, key):
    """Sixteen hex digits over a sorted record set and its zone key."""
    material = "|".join(
        [covered, name, str(ttl), ";".join(sorted(rdata)), key]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class Odometer:
    """Accumulates abstract work units."""

    __slots__ = ("clicks",)

    def __init__(self):
        self.clicks = 0

    def tick(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.clicks += amount

    def reset(self):
        self.clicks = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Odometer(clicks=%d)" % self.clicks