"""Question screening and chain validation.

A question names an owner, a type and the moment to judge at.  Screening checks
that the three names are present, that the owner is a string and that the type
is known.

Validation walks the zone cuts from the root down.  At every cut the key set
must replay its own signature, and the answer at the queried name must replay
under the last accepted key.

Every accepted question costs one unit per record set in the table.
"""

from __future__ import annotations

from . import Odometer, TYPES, sig_value

TTL_MAX = 604800
AT_MAX = 2147483647


def screen(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "shape"
    if not {"name", "rtype", "at"} <= set(spec):
        return False, "fields"
    if not isinstance(spec["name"], str):
        return False, "name"
    if spec["rtype"] not in TYPES:
        return False, "rtype"
    if not isinstance(spec["at"], int):
        return False, "at"
    return True, ""


def set_of(index, name, rtype):
    """Return ``(ttl, rdata)`` for one set, or ``None``."""
    return index["rrsets"].get((name, rtype))


def zone_path(name):
    """Cuts from the root down to ``name``."""
    zones = [""]
    labels = name.split(".") if name else []
    for position in range(len(labels) - 1, -1, -1):
        zones.append(".".join(labels[position:]))
    return zones


def keys_of(index, name):
    """Map key tag to key material for one zone, or ``None``."""
    entry = set_of(index, name, "DNSKEY")
    if entry is None:
        return None
    keys = {}
    for rdata in entry["rdata"]:
        _flags, _algorithm, tag, material = rdata.split(" ")
        keys[tag] = material
    return keys


def signature_of(index, name, covered, keys, at):
    """Return ``(ttl, tag, reason)`` for the signature covering one set."""
    signatures = set_of(index, name, "RRSIG")
    if signatures is None:
        return 0, "", "sig_missing"
    target = set_of(index, name, covered)
    if target is None:
        return 0, "", "no_rrset"
    reason = "sig_missing"
    for rdata in signatures["rdata"]:
        fields = rdata.split(" ")
        if len(fields) != 6:
            continue
        kind, _algorithm, tag, _inception, _expire, value = fields
        if kind != covered:
            continue
        if tag not in keys:
            reason = "bad_tag"
            continue
        expected = sig_value(covered, name, target["ttl"], target["rdata"], keys[tag])
        if expected != value:
            reason = "bad_sig"
            continue
        return min(target["ttl"], signatures["ttl"]), tag, ""
    return 0, "", reason


def validate(index, cache, spec, odometer=None):
    """Answer one question; returns a verdict dict."""
    odometer = odometer if odometer is not None else Odometer()
    good, reason = screen(spec)
    if not good:
        return {"ok": False, "status": "bogus", "reason": reason, "ttl": 0, "path": []}

    odometer.tick(1)
    name = spec["name"]
    rtype = spec["rtype"]
    at = spec["at"]
    key = (name, rtype, at)
    cached = cache.take(key)
    if cached is not None:
        return cached

    for _name, _rtype in index["order"]:
        odometer.tick(1)

    path = []
    ttl = TTL_MAX
    keys = {}
    for zone in zone_path(name):
        odometer.tick(2)
        keys = keys_of(index, zone)
        if keys is None:
            return {"ok": False, "status": "bogus", "reason": "no_key", "ttl": 0, "path": path}
        span, tag, why = signature_of(index, zone, "DNSKEY", keys, at)
        if why:
            return {"ok": False, "status": "bogus", "reason": why, "ttl": 0, "path": path}
        ttl = min(ttl, span)
        path.append(tag)

    answer = set_of(index, name, rtype)
    if answer is None:
        return {"ok": False, "status": "bogus", "reason": "no_rrset", "ttl": 0, "path": path}
    span, _tag, why = signature_of(index, name, rtype, keys, at)
    if why:
        return {"ok": False, "status": "bogus", "reason": why, "ttl": 0, "path": path}
    ttl = min(ttl, span)
    verdict = {"ok": True, "status": "secure", "reason": "", "ttl": ttl, "path": path}
    cache.hold(key, verdict)
    return verdict