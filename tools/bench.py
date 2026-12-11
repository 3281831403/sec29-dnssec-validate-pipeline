"""Target dashboard for the DNSSEC chain pipeline.

Prints the current value of every acceptance target beside its limit.  Run it
from the repository root with the system Python:

    python tools/bench.py
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dnschain import ANCHOR_KEY, ds_digest, index as index_mod, key_tag, pipeline, sig_value  # noqa: E402

INCEPTION = 1700000000
EXPIRY = 1900000000
TTL = 3600

INTAKE_LIMIT = 1512
MIXED_LIMIT = 2142
HOT_LIMIT = 614
SINGLE_LIMIT = 16
SCALE_LIMIT = 1071
PACK_SMALL_LIMIT = 8235
PACK_SCALE_LIMIT = 22966
PACK_PEAK_LIMIT = 72738

BAD_LINES = [
    "www.example.com\tA\t999999\t192.0.2.11",
    "www.example.com\tA\t-1\t192.0.2.11",
    "www.example.com\tTXT\t3600\thello",
    "NotAName\tA\t3600\t192.0.2.11",
    "www.example.com\tA\t3600\t999.0.2.11",
    "www.example.com\tA\t3600\t192.0.2",
    "www.example.com\tDS\t3600\tabcd 8 0011",
    "www.example.com\tDNSKEY\t3600\t257 8 abcd e1e1e1e1",
    "www.example.com\tRRSIG\t3600\tA 5 abcd 1700000000 1900000000 0011223344556677",
    "www.example.com\tNSEC\t3600\t",
    "www.example.com\tA\t3600\t192.0.2.11\textra",
    "",
    "www.example.com\tA\t\t192.0.2.11",
    "www.example.com\tDNSKEY\t3600\t257 8 0000 zzzzzzzz",
    "www.example.com\tRRSIG\t3600\tA 8 abcd 1700000000 1900000000 xyz",
]


def record(name, rtype, ttl, rdata):
    return "\t".join([name, rtype, str(ttl), rdata])


def signed(name, covered, rdata, key, ttl=TTL, inception=INCEPTION, expiry=EXPIRY):
    value = sig_value(covered, name, ttl, rdata, key)
    return record(name, "RRSIG", ttl, "%s 8 %s %d %d %s" % (covered, key_tag(name, key), inception, expiry, value))


def zone(name, key, parent=None, parent_key=None, address=None, nsec=False,
         inception=INCEPTION, expiry=EXPIRY):
    tag = key_tag(name, key)
    key_rdata = "257 8 %s %s" % (tag, key)
    lines = [record(name, "DNSKEY", TTL, key_rdata),
             signed(name, "DNSKEY", [key_rdata], key, inception=inception, expiry=expiry)]
    if parent is not None:
        ds_rdata = "%s 8 %s" % (tag, ds_digest(name, tag, key))
        lines.append(record(name, "DS", TTL, ds_rdata))
        lines.append(signed(name, "DS", [ds_rdata], parent_key))
    if address is not None:
        lines.append(record(name, "A", TTL, address))
        lines.append(signed(name, "A", [address], key))
    if nsec:
        lines.append(record(name, "NSEC", TTL, "zzz"))
        lines.append(signed(name, "NSEC", ["zzz"], key))
    return lines


def tree(count, denied_share=4):
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("net", "c0c0c0c1", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0")
    names = []
    for number in range(1, count + 1):
        name = "z%02d.example.com" % number
        key = "d1d1d1%02x" % number
        address = "192.0.2.%d" % (number % 250 + 1)
        denied = number % denied_share == 0
        lines += zone(name, key, parent="example.com", parent_key="e1e1e1e1",
                      address=None if denied else address, nsec=denied)
        names.append(name)
    return lines, names


def asks_for(names, rounds=6, base=INCEPTION + 10):
    unique = []
    for round_no in range(rounds):
        for name in names:
            unique.append({"name": name, "rtype": "A", "at": base + round_no})
    return unique


def row(label, value, limit):
    mark = "ok  " if value <= limit else "FAIL"
    print("%-26s %10s   limit %-10s %s" % (label, value, limit, mark))


def main():
    print("dnssec chain targets")
    print("-" * 62)

    small, names = tree(20)
    state = pipeline.open_batch(small)
    state["odometer"].reset()
    mixed = []
    for spec in asks_for(names):
        mixed.extend((spec, dict(spec)))
    for spec in mixed:
        pipeline.validate(state, spec)
    row("240 ask units", state["odometer"].clicks, MIXED_LIMIT)
    row("pack bytes (20 zones)", len(index_mod.pack(state["index"])), PACK_SMALL_LIMIT)

    single = pipeline.open_batch(small)
    single["odometer"].reset()
    pipeline.validate(single, {"name": names[0], "rtype": "A", "at": INCEPTION + 10})
    row("single ask units", single["odometer"].clicks, SINGLE_LIMIT)

    hot = pipeline.open_batch(small, capacity=8)
    hot["odometer"].reset()
    hot_specs = [{"name": names[n], "rtype": "A", "at": INCEPTION + 10} for n in range(8)]
    for _ in range(30):
        for spec in hot_specs:
            pipeline.validate(hot, spec)
    row("240 hot units", hot["odometer"].clicks, HOT_LIMIT)

    big, big_names = tree(60)
    big_state = pipeline.open_batch(big)
    big_state["odometer"].reset()
    scale = []
    for spec in asks_for(big_names, rounds=1):
        scale.extend((spec, dict(spec)))
    for spec in scale:
        pipeline.validate(big_state, spec)
    row("scale ask units (160)", big_state["odometer"].clicks, SCALE_LIMIT)
    data = index_mod.pack(big_state["index"])
    row("pack bytes (60 zones)", len(data), PACK_SCALE_LIMIT)
    del data
    gc.collect()
    tracemalloc.start()
    index_mod.pack(big_state["index"])
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    row("pack peak bytes", peak, PACK_PEAK_LIMIT)

    batch = big[:285] + BAD_LINES
    intake_state = pipeline.open_batch(batch)
    row("intake units (300)", intake_state["odometer"].clicks, INTAKE_LIMIT)
    report = pipeline.summary(intake_state)
    print("%-26s %10s   limit %-10s %s" % (
        "intake accepted", report.get("accepted", "?"), 285,
        "ok  " if report.get("accepted") == 285 else "FAIL"))
    print("%-26s %10s   limit %-10s %s" % (
        "intake rejected", report.get("rejected", "?"), 15,
        "ok  " if report.get("rejected") == 15 else "FAIL"))
    print("%-26s %10s   reasons %s" % (
        "refusal reasons", sum(report.get("reject_reasons", {}).values()),
        report.get("reject_reasons")))

    keys = len(pipeline.summary(state))
    print("%-26s %10s   limit %-10s %s" % ("summary keys", keys, 12, "ok  " if keys == 12 else "FAIL"))

    first = index_mod.pack(pipeline.open_batch(small)["index"])
    second = index_mod.pack(pipeline.open_batch(small)["index"])
    print("%-26s %10s   limit %-10s %s" % ("deterministic pack", int(first == second), 1,
                                           "ok  " if first == second else "FAIL"))
    print("%-26s %10s   limit %-10s %s" % (
        "deterministic text",
        int(pipeline.summary_text(state) == pipeline.summary_text(state)), 1,
        "ok  " if pipeline.summary_text(state) == pipeline.summary_text(state) else "FAIL"))

    cold = pipeline.open_batch(small, capacity=0)
    warm = pipeline.open_batch(small, capacity=3)
    same = all(
        pipeline.validate(cold, spec) == pipeline.validate(warm, spec)
        for spec in asks_for(names, rounds=1)
    )
    print("%-26s %10s   limit %-10s %s" % ("cold/warm agree", int(same), 1,
                                           "ok  " if same else "FAIL"))

    print("-" * 62)
    print("status line:", json.dumps(pipeline.summary(state), sort_keys=True)[:120] + "...")


if __name__ == "__main__":
    main()