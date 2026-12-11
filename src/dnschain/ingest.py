"""Intake for a zone export.

One entry is four tab separated facts: ``name<TAB>type<TAB>ttl<TAB>rdata``.
The name is the empty root or one to six lower case labels; the type is one of
the five known kinds; the ttl is a plain decimal in ``0..604800``; the record
data has the shape its type demands and, for DNSKEY, carries the tag that the
name and key material actually derive.

An entry is taken whole or refused under the first rule it broke.  Reading a
line costs one unit and taking one costs three more, so every line is four
units or fewer.
"""

from __future__ import annotations

import re

from . import Odometer, TYPES, key_tag

NAME_MAX = 80
TTL_MAX = 604800

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$")
_DNSKEY = re.compile(r"^(256|257) 8 [0-9a-f]{4} [0-9a-f]{8}$")
_DS = re.compile(r"^[0-9a-f]{4} 8 [0-9a-f]{16}$")
_RRSIG = re.compile(
    r"^(DNSKEY|DS|A|NSEC|RRSIG) 8 [0-9a-f]{4} [0-9]+ [0-9]+ [0-9a-f]{16}$"
)
_ADDRESS = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def name_ok(text):
    """True when ``text`` is a well formed absolute name."""
    if not isinstance(text, str) or len(text) > NAME_MAX:
        return False
    if text == "":
        return True
    labels = text.split(".")
    if not 1 <= len(labels) <= 6:
        return False
    return all(_LABEL.match(label) for label in labels)


def address_ok(rdata):
    """True when ``rdata`` is four decimal octets in range."""
    match = _ADDRESS.match(rdata)
    if match is None:
        return False
    return all(0 <= int(part) <= 255 for part in match.groups())


def rdata_ok(name, rtype, rdata):
    """True when ``rdata`` fits ``rtype``."""
    if rtype == "DNSKEY":
        if not _DNSKEY.match(rdata):
            return False
        _flags, _algorithm, tag, material = rdata.split(" ")
        return key_tag(name, material) == tag
    if rtype == "DS":
        return bool(_DS.match(rdata))
    if rtype == "RRSIG":
        return bool(_RRSIG.match(rdata))
    if rtype == "A":
        return address_ok(rdata)
    if rtype == "NSEC":
        return bool(rdata)
    return False


def parse(lines, odometer=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    odometer = odometer if odometer is not None else Odometer()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        odometer.tick(1)
        if not isinstance(line, str):
            refuse("shape")
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            refuse("shape")
            continue
        name, rtype, ttl_text, rdata = parts
        if not name_ok(name):
            refuse("name")
            continue
        if rtype not in TYPES:
            refuse("type")
            continue
        if not ttl_text or not ttl_text.lstrip("-").isdigit():
            refuse("shape")
            continue
        ttl = int(ttl_text)
        if ttl < 0 or ttl > TTL_MAX:
            refuse("ttl")
            continue
        if not rdata_ok(name, rtype, rdata):
            refuse("rdata")
            continue
        odometer.tick(3)
        records.append(
            {
                "id": len(records),
                "name": name,
                "rtype": rtype,
                "ttl": int(ttl_text),
                "rdata": rdata,
            }
        )
    return records, reasons
