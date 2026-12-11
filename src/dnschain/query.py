"""Question screening and chain validation.

A question names an owner, a type and the moment to judge at.  Screening checks
that the three fields are present and well formed; a rejected question returns a
bogus verdict and touches no state.

Validation walks the zone cuts from the root down.  At every cut the zone's key
set must replay its own signature under one of its keys.  The root must carry
the configured anchor key; every other cut must hold a delegation set in the
parent whose signed digest endorses one of the child's keys.  An answer set then
has to replay under the last accepted key, inside its signature's validity
window.  A name that holds only a signed denial is reported as ``denied``.

The walk produces a time-independent fact that also remembers the validity
window of every signature that replayed, so the same fact can be cached across
questions and re-resolved against any ``at``.

Reasons never substitute for one another:

* ``untrusted_root`` - the root key set does not carry the anchor
* ``ds_missing``     - the parent holds no delegation for the child
* ``bad_ds``         - the delegation digest does not match any child key
* ``expired_sig``    - a replayable signature is outside its validity window
* ``bad_sig``        - an answer or key set does not replay under an accepted key
* ``no_rrset``       - the queried name holds neither an answer nor a denial

An accepted question costs one unit, a cached replay one more, and a full walk
two units per accepted zone cut.
"""

from __future__ import annotations

from . import ANCHOR_KEY, Odometer, TYPES, ds_digest, key_tag, sig_value
from .ingest import name_ok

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
    if not isinstance(spec["at"], int) or isinstance(spec["at"], bool):
        return False, "at"
    if not 0 <= spec["at"] <= AT_MAX:
        return False, "at"
    if not name_ok(spec["name"]):
        return False, "name"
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


def replay(index, name, covered, keys):
    """Inspect every signature covering one set.

    Returns ``(ttl, tag, windows, reason)``.  ``windows`` lists the
    ``(inception, expiry)`` span of each signature made by an accepted key that
    replays the set; ``reason`` is empty when at least one such signature
    exists, otherwise the most specific failure found.

    ``keys`` is the accepted key material for the signer: the zone's own keys
    for self-signed sets, or the parent zone's keys for a delegation set.  Key
    tags are always derived under the owner name, which is where the records
    live.
    """
    target = set_of(index, name, covered)
    if target is None:
        return 0, "", [], "no_rrset"
    signatures = index["sigs"].get((name, covered))
    if signatures is None:
        return 0, "", [], "sig_missing"
    reason = "sig_missing"
    tag = ""
    windows = []
    accepted = {key_tag(name, material): material for material in keys.values()}
    for rdata in signatures["rdata"]:
        fields = rdata.split(" ")
        if len(fields) != 6:
            continue
        kind, _algorithm, sig_tag, inception, expire, value = fields
        if kind != covered or sig_tag not in accepted:
            continue
        expected = sig_value(
            covered, name, target["ttl"], target["rdata"], accepted[sig_tag]
        )
        if expected != value:
            reason = "bad_sig"
            continue
        if not tag:
            tag = sig_tag
        # Every replayable signature contributes its window; the fact is only
        # valid at a moment covered by at least one of them.
        windows.append((int(inception), int(expire)))
        reason = ""
    ttl = min(target["ttl"], signatures["ttl"]) if windows else 0
    return ttl, tag, windows, reason


def delegation_ok(index, parent, child, child_keys):
    """Check the parent's signed delegation digest endorses a child key."""
    ds_set = set_of(index, child, "DS")
    if ds_set is None:
        return "ds_missing"
    parent_keys = keys_of(index, parent)
    _ttl, _tag, _windows, why = replay(index, child, "DS", parent_keys)
    if why:
        return why
    for rdata in ds_set["rdata"]:
        tag, _algorithm, digest = rdata.split(" ")
        material = child_keys.get(tag)
        if material is not None and ds_digest(child, tag, material) == digest:
            return ""
    return "bad_ds"


def bogus(reason, path):
    return {"ok": False, "status": "bogus", "reason": reason, "ttl": 0, "path": list(path)}


def _resolve(fact, at):
    """Turn a cached chain fact into a verdict for one moment in time.

    The answer's lifetime is the shortest segment on the chain: every segment
    is already in force once its own inception has passed, so the only binding
    limits are the earliest inception and the earliest expiry across all
    signatures that replayed.
    """
    if fact["kind"] == "bogus":
        return bogus(fact["reason"], fact["path"])
    inception = min(left for left, _right in fact["windows"])
    expiry = min(right for _left, right in fact["windows"])
    if not inception <= at <= expiry:
        return bogus("expired_sig", fact["path"])
    return {
        "ok": True,
        "status": fact["kind"],
        "reason": "",
        "ttl": fact["ttl"],
        "path": list(fact["path"]),
    }


def validate(index, cache, spec, odometer=None):
    """Answer one accepted question; returns a verdict dict."""
    odometer = odometer if odometer is not None else Odometer()
    good, reason = screen(spec)
    if not good:
        return bogus(reason, [])

    odometer.tick(1)
    name = spec["name"]
    rtype = spec["rtype"]
    at = spec["at"]
    cache_key = (name, rtype)
    cached = cache.take(cache_key)
    if cached is not None:
        odometer.tick(1)
        return _resolve(cached, at)

    path = []
    ttl = TTL_MAX
    windows = []
    zones = zone_path(name)
    for depth, zone in enumerate(zones):
        odometer.tick(2)
        keys = keys_of(index, zone)
        if keys is None:
            return bogus("no_key", path)
        if depth == 0:
            if ANCHOR_KEY not in keys.values():
                return bogus("untrusted_root", path)
        else:
            why = delegation_ok(index, zones[depth - 1], zone, keys)
            if why:
                return bogus(why, path)
        span, tag, spans, why = replay(index, zone, "DNSKEY", keys)
        if why:
            return bogus(why, path)
        ttl = min(ttl, span)
        windows.extend(spans)
        path.append(tag)

    answer = set_of(index, name, rtype)
    if answer is None:
        denial = set_of(index, name, "NSEC")
        if denial is not None:
            keys = keys_of(index, name)
            span, _tag, spans, why = replay(index, name, "NSEC", keys)
            if why:
                return bogus(why, path)
            fact = {
                "kind": "denied",
                "path": path,
                "ttl": min(ttl, span),
                "windows": windows + spans,
            }
            cache.hold(cache_key, fact)
            return _resolve(fact, at)
        return bogus("no_rrset", path)

    keys = keys_of(index, name)
    span, _tag, spans, why = replay(index, name, rtype, keys)
    if why:
        return bogus(why, path)
    fact = {
        "kind": "secure",
        "path": path,
        "ttl": min(ttl, span),
        "windows": windows + spans,
    }
    cache.hold(cache_key, fact)
    return _resolve(fact, at)
