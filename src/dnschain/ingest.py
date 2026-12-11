"""Intake for a zone export.

One entry is four tab separated facts: ``name<TAB>type<TAB>ttl<TAB>rdata``.
The name is the empty root or one to six lower case labels; the type is one of
the five known kinds; the ttl is a plain decimal; the record data has the shape
its type demands.

An entry is taken whole or refused under the first rule it broke.  Reading a
line costs four units.
"""

from __future__ import annotations

import re

from . import Odometer, TYPES

NAME_MAX = 80
TTL_MAX = 604800

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$")
_DNSKEY = re.compile(r"^(?:256|257) 8 [0-9a-f]{4} [0-9a-f]{8}$")
_DS = re.compile(r"^[0-9a-f]{4} 8 [0-9a-f]{16}$")
_RRSIG = re.compile(
    r"^(?:DNSKEY|DS|A|NSEC|RRSIG) [0-9]+ [0-9a-f]{4} [0-9]{9,10} [0-9]{9,10} [0-9a-f]{16}$"
)
_ADDRESS = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

BASE_TTL = 300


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


def rdata_ok(name, rtype, rdata):
    """True when ``rdata`` fits ``rtype``."""
    if rtype == "DNSKEY":
        return bool(_DNSKEY.match(rdata))
    if rtype == "DS":
        return bool(_DS.match(rdata))
    if rtype == "RRSIG":
        return bool(_RRSIG.match(rdata))
    if rtype == "A":
        return bool(_ADDRESS.match(rdata))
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
        if not ttl_text.isdigit() or int(ttl_text) > TTL_MAX:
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
                "ttl": BASE_TTL,
                "rdata": rdata,
            }
        )
    return records, reasons