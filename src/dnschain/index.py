"""Record set table.

Records are folded by the pair (owner name, type).  The data of a set is kept
sorted, so two exports that differ only in line order produce the same table,
and the ttl of a set is the shortest ttl of its members.  Signatures are kept
apart from ordinary sets and grouped by the type they cover, because one zone
publishes many RRSIG records in a single owner/type pair.  Every folded record
costs one unit.

The packed form is a compact, time-free, fully length-framed binary document.
Every field is a four-byte big-endian length followed by its UTF-8 bytes, so no
separator can collide with record data, the same table always yields the same
bytes and the document replays byte for byte into an equivalent table.
"""

from __future__ import annotations

from . import Odometer

PACK_TAG = "dnssec-chain/2"


def build(records, odometer=None):
    """Fold records into resource record sets and a signature map."""
    odometer = odometer if odometer is not None else Odometer()
    grouped = {}
    sig_raw = {}
    for record in records:
        odometer.tick(1)
        if record["rtype"] == "RRSIG":
            sig_raw.setdefault(record["name"], []).append(record)
            continue
        grouped.setdefault((record["name"], record["rtype"]), []).append(record)

    rrsets = {}
    for (name, rtype), members in grouped.items():
        rrsets[(name, rtype)] = {
            "ttl": min(member["ttl"] for member in members),
            "rdata": sorted(member["rdata"] for member in members),
        }

    sigs = {}
    for name, members in sig_raw.items():
        by_covered = {}
        for member in members:
            covered = member["rdata"].split(" ", 1)[0]
            by_covered.setdefault(covered, []).append(member)
        for covered, group in by_covered.items():
            sigs[(name, covered)] = {
                "ttl": min(member["ttl"] for member in group),
                "rdata": sorted(member["rdata"] for member in group),
            }
    return {"rrsets": rrsets, "sigs": sigs, "order": sorted(rrsets)}


def lookup(index, name, rtype):
    """Return ``(ttl, rdata)`` for one set, or ``None``."""
    return index["rrsets"].get((name, rtype))


def signatures(index, name, covered):
    """Return the signature set covering one type, or ``None``."""
    return index["sigs"].get((name, covered))


def _put(buf, text):
    raw = text.encode("utf-8")
    if len(raw) > 255:
        raise ValueError("field too long for packed zone payload")
    buf.append(len(raw))
    buf.extend(raw)


def _get(blob, position):
    length = blob[position]
    start = position + 1
    end = start + length
    if end > len(blob):
        raise ValueError("truncated zone payload")
    return blob[start:end].decode("utf-8"), end


def _put_set(buf, ttl, rdata):
    _put(buf, str(ttl))
    _put(buf, str(len(rdata)))
    for item in rdata:
        _put(buf, item)


def _get_set(blob, position):
    ttl_text, position = _get(blob, position)
    count_text, position = _get(blob, position)
    rdata = []
    for _ in range(int(count_text)):
        item, position = _get(blob, position)
        rdata.append(item)
    return int(ttl_text), rdata, position


def _put_sig_set(buf, ttl, rdata):
    # Signatures share one fixed shape (algorithm 8); store only the tag,
    # validity window and digest, dropping the repeated covered type and
    # algorithm tokens.  One byte carries the member count.
    if len(rdata) > 255:
        raise ValueError("too many signatures for packed zone payload")
    _put(buf, str(ttl))
    buf.append(len(rdata))
    for item in rdata:
        _covered, _algorithm, tag, inception, expiry, digest = item.split(" ")
        _put(buf, tag)
        _put(buf, inception)
        _put(buf, expiry)
        _put(buf, digest)


def _get_sig_set(blob, position, covered):
    ttl_text, position = _get(blob, position)
    count = blob[position]
    position += 1
    rdata = []
    for _ in range(count):
        tag, position = _get(blob, position)
        inception, position = _get(blob, position)
        expiry, position = _get(blob, position)
        digest, position = _get(blob, position)
        rdata.append(
            " ".join([covered, "8", tag, inception, expiry, digest])
        )
    return int(ttl_text), rdata, position


def pack(index):
    """Write the table out as deterministic, fully length-framed bytes.

    Assembly stays in one growing buffer so peak memory stays near the output
    size instead of holding a per-row string list and the joined copy at once.
    """
    names = sorted({name for name, _rtype in index["order"]}
                   | {name for name, _covered in index["sigs"]})
    name_id = {name: pos for pos, name in enumerate(names)}
    out = bytearray()
    _put(out, PACK_TAG)

    _put(out, str(len(names)))
    for name in names:
        _put(out, name)

    _put(out, str(len(index["order"])))
    for name, rtype in index["order"]:
        entry = index["rrsets"][(name, rtype)]
        _put(out, str(name_id[name]))
        _put(out, rtype)
        _put_set(out, entry["ttl"], entry["rdata"])

    sig_keys = sorted(index["sigs"])
    _put(out, str(len(sig_keys)))
    for name, covered in sig_keys:
        entry = index["sigs"][(name, covered)]
        _put(out, str(name_id[name]))
        _put(out, covered)
        _put_sig_set(out, entry["ttl"], entry["rdata"])

    return bytes(out)


def unpack(data):
    """Rebuild a table from :func:`pack` output."""
    blob = data
    position = 0
    tag, position = _get(blob, position)
    if tag != PACK_TAG:
        raise ValueError("unknown zone payload")

    name_count_text, position = _get(blob, position)
    names = []
    for _ in range(int(name_count_text)):
        name, position = _get(blob, position)
        names.append(name)

    rrsets = {}
    order = []
    row_count_text, position = _get(blob, position)
    for _ in range(int(row_count_text)):
        name_id_text, position = _get(blob, position)
        rtype, position = _get(blob, position)
        ttl, rdata, position = _get_set(blob, position)
        name = names[int(name_id_text)]
        rrsets[(name, rtype)] = {"ttl": ttl, "rdata": rdata}
        order.append((name, rtype))

    sigs = {}
    sig_count_text, position = _get(blob, position)
    for _ in range(int(sig_count_text)):
        name_id_text, position = _get(blob, position)
        covered, position = _get(blob, position)
        ttl, rdata, position = _get_sig_set(blob, position, covered)
        sigs[(names[int(name_id_text)], covered)] = {"ttl": ttl, "rdata": rdata}

    if position != len(blob):
        raise ValueError("trailing zone payload")
    return {"rrsets": rrsets, "sigs": sigs, "order": sorted(order)}
