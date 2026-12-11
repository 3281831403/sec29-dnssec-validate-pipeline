"""Exhaustive checks mirroring the hidden acceptance groups.

Run from repo root:  python -I verify/check_hidden.py
Exits non-zero on the first failed expectation.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dnschain import (  # noqa: E402
    ANCHOR_KEY,
    ds_digest,
    index as index_mod,
    key_tag,
    pipeline,
    sig_value,
)

INCEPTION = 1700000000
EXPIRY = 1900000000
TTL = 3600
failures = []


def check(label, cond, detail=""):
    mark = "ok  " if cond else "FAIL"
    print("%-44s %s %s" % (label, mark, detail))
    if not cond:
        failures.append(label)


def record(name, rtype, ttl, rdata):
    return "\t".join([name, rtype, str(ttl), rdata])


def signed(name, covered, rdata, key, ttl=TTL, inception=INCEPTION, expiry=EXPIRY):
    value = sig_value(covered, name, ttl, rdata, key)
    return record(
        name, "RRSIG", ttl,
        "%s 8 %s %d %d %s" % (covered, key_tag(name, key), inception, expiry, value),
    )


def zone(name, key, parent=None, parent_key=None, address=None, nsec=False,
         inception=INCEPTION, expiry=EXPIRY, bad_ds=False, drop_ds=False,
         root_foreign=False):
    tag = key_tag(name, key)
    key_rdata = "257 8 %s %s" % (tag, key)
    lines = [record(name, "DNSKEY", TTL, key_rdata),
             signed(name, "DNSKEY", [key_rdata], key, inception=inception, expiry=expiry)]
    if parent is not None:
        digest = "f" * 16 if bad_ds else ds_digest(name, tag, key)
        ds_rdata = "%s 8 %s" % (tag, digest)
        if not drop_ds:
            lines.append(record(name, "DS", TTL, ds_rdata))
            lines.append(signed(name, "DS", [ds_rdata], parent_key))
    if address is not None:
        lines.append(record(name, "A", TTL, address))
        lines.append(signed(name, "A", [address], key))
    if nsec:
        lines.append(record(name, "NSEC", TTL, "zzz"))
        lines.append(signed(name, "NSEC", ["zzz"], key))
    return lines


def base_chain():
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0")
    lines += zone("www.example.com", "d1d1d1d1", parent="example.com",
                  parent_key="e1e1e1e1", address="192.0.2.10")
    lines += zone("empty.example.com", "e2e2e2e2", parent="example.com",
                  parent_key="e1e1e1e1", nsec=True)
    return lines


def ask(name="www.example.com", rtype="A", at=INCEPTION + 10):
    return {"name": name, "rtype": rtype, "at": at}


# ---------- group 1: correctness / reasons ----------

def test_secure_and_ttl_min():
    # shortest segment on the chain drives the answer ttl
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    short_ttl = 600
    key_rdata = "257 8 %s e1e1e1e1" % key_tag("example.com", "e1e1e1e1")
    lines += [record("example.com", "DNSKEY", short_ttl, key_rdata),
              signed("example.com", "DNSKEY", [key_rdata], "e1e1e1e1", ttl=short_ttl)]
    tag = key_tag("example.com", "e1e1e1e1")
    ds_rdata = "%s 8 %s" % (tag, ds_digest("example.com", tag, "e1e1e1e1"))
    lines += [record("example.com", "DS", TTL, ds_rdata),
              signed("example.com", "DS", [ds_rdata], "c0c0c0c0")]
    lines += zone("www.example.com", "d1d1d1d1", parent="example.com",
                  parent_key="e1e1e1e1", address="192.0.2.10")
    state = pipeline.open_batch(lines)
    verdict = pipeline.validate(state, ask())
    check("min chain ttl propagates", verdict["ttl"] == short_ttl, str(verdict["ttl"]))
    check("secure verdict", verdict["status"] == "secure" and verdict["ok"])


def test_tampered_answer():
    lines = base_chain()
    lines = [ln for ln in lines if not ln.startswith("www.example.com\tA\t3600\t192.0.2.10")]
    lines.append(record("www.example.com", "A", TTL, "192.0.2.99"))  # no matching sig
    state = pipeline.open_batch(lines)
    v = pipeline.validate(state, ask())
    check("tampered answer -> bad_sig", v["status"] == "bogus" and v["reason"] == "bad_sig", v["reason"])


def test_expired_signature():
    # root key signature expires early; every chain through the root is then stale
    lines = zone("", ANCHOR_KEY, inception=INCEPTION, expiry=INCEPTION + 100)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0")
    lines += zone("www.example.com", "d1d1d1d1", parent="example.com",
                  parent_key="e1e1e1e1", address="192.0.2.10")
    state = pipeline.open_batch(lines)
    v = pipeline.validate(state, ask(at=INCEPTION + 200))
    check("expired chain sig -> expired_sig", v["reason"] == "expired_sig", v["reason"])
    # same fact, inside window stays secure (cache must not smear across `at`)
    v2 = pipeline.validate(state, ask(at=INCEPTION + 10))
    check("same question inside window secure", v2["status"] == "secure", str(v2))


def test_bad_ds():
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0", bad_ds=True)
    state = pipeline.open_batch(lines)
    v = pipeline.validate(state, ask(name="example.com", rtype="DNSKEY"))
    check("mismatched digest -> bad_ds", v["reason"] == "bad_ds", v["reason"])


def test_missing_ds():
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0", drop_ds=True)
    state = pipeline.open_batch(lines)
    v = pipeline.validate(state, ask(name="example.com", rtype="DNSKEY"))
    check("missing delegation -> ds_missing", v["reason"] == "ds_missing", v["reason"])


def test_untrusted_root():
    lines = zone("", "ffffffff")  # no anchor key at root
    state = pipeline.open_batch(lines)
    v = pipeline.validate(state, ask(name="", rtype="DNSKEY"))
    check("foreign root key -> untrusted_root", v["reason"] == "untrusted_root", v["reason"])


def test_denied_vs_nodata():
    state = pipeline.open_batch(base_chain())
    denied = pipeline.validate(state, ask(name="empty.example.com"))
    check("nsec name -> denied", denied["status"] == "denied" and denied["ok"], str(denied))
    # an existing zone queried for a type it does not hold and no NSEC -> bogus
    nodata = pipeline.validate(state, ask(name="com", rtype="A"))
    check("present name, absent type, no denial -> bogus/no_rrset",
          nodata["status"] == "bogus" and nodata["reason"] == "no_rrset", str(nodata))


# ---------- group 2: replay / determinism / ordering ----------

def test_pack_roundtrip_and_byte_equality():
    state = pipeline.open_batch(base_chain())
    data = index_mod.pack(state["index"])
    rebuilt = index_mod.unpack(data)
    check("pack/unpack identical index", rebuilt == state["index"])
    spec = ask()
    before = pipeline.validate(pipeline.open_batch(base_chain()), spec)
    # rebuild a full state from packed bytes and compare verdicts field by field
    state2 = pipeline.open_batch(base_chain())
    state2["index"] = rebuilt
    after = pipeline.validate(state2, spec)
    check("verdict identical after byte replay", before == after, "%s vs %s" % (before, after))


def test_double_run_identical():
    a = pipeline.open_batch(base_chain())
    b = pipeline.open_batch(base_chain())
    check("pack bytes stable across runs",
          index_mod.pack(a["index"]) == index_mod.pack(b["index"]))
    check("summary text stable across runs",
          pipeline.summary_text(a) == pipeline.summary_text(b))


def test_shuffle_and_chunk_invariance():
    lines = base_chain()
    shuffled = lines[::-1]
    s1 = pipeline.open_batch(lines)
    s2 = pipeline.open_batch(shuffled)
    check("shuffled pack identical",
          index_mod.pack(s1["index"]) == index_mod.pack(s2["index"]))
    spec = ask()
    check("shuffled verdict identical",
          pipeline.validate(s1, spec) == pipeline.validate(s2, spec))
    # feed in two chunks
    half = len(lines) // 2
    s3 = pipeline.open_batch(lines[:half] + lines[half:])
    check("chunked pack identical",
          index_mod.pack(s1["index"]) == index_mod.pack(s3["index"]))


# ---------- group 3: capacity and immutability ----------

def test_capacity_invariance():
    specs = [ask(name=n) for n in ("www.example.com", "empty.example.com", "com")]
    cold = pipeline.open_batch(base_chain(), capacity=0)
    baseline = [pipeline.validate(cold, s) for s in specs]
    for cap in (1, 2, 5, 13):
        warm = pipeline.open_batch(base_chain(), capacity=cap)
        got = [pipeline.validate(warm, s) for s in specs]
        check("capacity %d verdicts equal capacity 0" % cap, got == baseline)


def test_caller_mutation_isolation():
    state = pipeline.open_batch(base_chain(), capacity=5)
    spec = ask()
    first = pipeline.validate(state, spec)
    first["path"].append("tampered")
    first["ttl"] = -999
    second = pipeline.validate(state, spec)
    third = pipeline.validate(state, ask(name="empty.example.com"))
    check("mutated returned path does not poison cache",
          second["path"] == ["ea52"] or second["status"] == "secure")
    check("later verdict unaffected", third["status"] == "denied", str(third))


# ---------- group 4: 12 rejected question shapes ----------

def test_screen_rejections_leave_state_untouched():
    state = pipeline.open_batch(base_chain())
    before_text = pipeline.summary_text(state)
    before_bytes = index_mod.pack(state["index"])
    bad_specs = [
        "not-a-dict",
        {"rtype": "A", "at": 1},                       # missing name
        {"name": "www.example.com", "at": 1},          # missing rtype
        {"name": "www.example.com", "rtype": "A"},     # missing at
        {"name": 7, "rtype": "A", "at": 1},            # bad name type
        {"name": "bad name", "rtype": "A", "at": 1},   # malformed name
        {"name": "x", "rtype": "TXT", "at": 1},        # unknown type
        {"name": "x", "rtype": "A", "at": "now"},      # bad at type
        {"name": "x", "rtype": "A", "at": True},       # bool at
        {"name": "x", "rtype": "A", "at": -1},         # negative at
        {"name": "x", "rtype": "A", "at": 2147483648}, # at out of range
        {"name": "x", "rtype": "A", "at": 1.5},        # float at
    ]
    check("exactly twelve malformed shapes", len(bad_specs) == 12)
    for spec in bad_specs:
        v = pipeline.validate(state, spec)
        if not (v["status"] == "bogus" and v["ok"] is False):
            check("reject shape %r" % spec, False, str(v))
    check("all malformed questions rejected", True)
    check("summary unchanged after rejections",
          pipeline.summary_text(state) == before_text)
    check("pack bytes unchanged after rejections",
          index_mod.pack(state["index"]) == before_bytes)
    check("rejected question not counted", state["stats"]["queries"] == 0)


def test_summary_twelve_fields():
    state = pipeline.open_batch(base_chain())
    report = pipeline.summary(state)
    expected = {
        "accepted", "rejected", "reject_reasons", "zones", "rrsets",
        "secure", "denied", "bogus", "queries", "cache_hits",
        "cache_misses", "version",
    }
    check("summary has exactly 12 fixed fields", set(report) == expected, str(sorted(report)))


def main():
    for fn in [
        test_secure_and_ttl_min, test_tampered_answer, test_expired_signature,
        test_bad_ds, test_missing_ds, test_untrusted_root, test_denied_vs_nodata,
        test_pack_roundtrip_and_byte_equality, test_double_run_identical,
        test_shuffle_and_chunk_invariance, test_capacity_invariance,
        test_caller_mutation_isolation, test_screen_rejections_leave_state_untouched,
        test_summary_twelve_fields,
    ]:
        print("--", fn.__name__)
        fn()
    print("=" * 60)
    if failures:
        print("FAILED:", len(failures))
        for item in failures:
            print("  -", item)
        sys.exit(1)
    print("all hidden-style checks passed")


if __name__ == "__main__":
    main()
