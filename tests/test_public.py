"""Public smoke tests for the DNSSEC chain pipeline.

Five checks: the batch summary shape, intake refusal, a secure chain, a
tampered answer and a denial record.
"""

from __future__ import annotations

from dnschain import ANCHOR_KEY, ds_digest, key_tag, pipeline, sig_value

INCEPTION = 1700000000
EXPIRY = 1900000000
TTL = 3600

SUMMARY_KEYS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "zones",
    "rrsets",
    "secure",
    "denied",
    "bogus",
    "queries",
    "cache_hits",
    "cache_misses",
    "version",
}


def record(name, rtype, ttl, rdata):
    return "\t".join([name, rtype, str(ttl), rdata])


def signed(name, covered, rdata, key, ttl=TTL, inception=INCEPTION, expiry=EXPIRY):
    value = sig_value(covered, name, ttl, rdata, key)
    tag = key_tag(name, key)
    return record(
        name, "RRSIG", ttl, "%s 8 %s %d %d %s" % (covered, tag, inception, expiry, value)
    )


def zone(name, key, parent=None, parent_key=None, address=None, nsec=False):
    tag = key_tag(name, key)
    key_rdata = "257 8 %s %s" % (tag, key)
    lines = [record(name, "DNSKEY", TTL, key_rdata), signed(name, "DNSKEY", [key_rdata], key)]
    if parent is not None:
        digest = ds_digest(name, tag, key)
        ds_rdata = "%s 8 %s" % (tag, digest)
        lines.append(record(name, "DS", TTL, ds_rdata))
        lines.append(signed(name, "DS", [ds_rdata], parent_key))
    if address is not None:
        lines.append(record(name, "A", TTL, address))
        lines.append(signed(name, "A", [address], key))
    if nsec:
        lines.append(record(name, "NSEC", TTL, "zzz"))
        lines.append(signed(name, "NSEC", ["zzz"], key))
    return lines


def chain():
    lines = zone("", ANCHOR_KEY)
    lines += zone("com", "c0c0c0c0", parent="", parent_key=ANCHOR_KEY)
    lines += zone("example.com", "e1e1e1e1", parent="com", parent_key="c0c0c0c0")
    lines += zone(
        "www.example.com", "d1d1d1d1", parent="example.com", parent_key="e1e1e1e1",
        address="192.0.2.10",
    )
    lines += zone(
        "empty.example.com", "e2e2e2e2", parent="example.com", parent_key="e1e1e1e1",
        nsec=True,
    )
    return lines


def test_batch_summary_shape():
    state = pipeline.open_batch(chain())
    report = pipeline.summary(state)
    assert set(report) == SUMMARY_KEYS
    assert report["accepted"] == len(state["records"])
    assert report["rejected"] == 0
    assert report["zones"] == 5
    assert report["version"] == "1"


def test_intake_refuses_broken_record():
    lines = chain()
    lines += [
        "www.example.com\tA\t999999\t192.0.2.11",
        "www.example.com\tA\t3600\t999.0.2.11",
        "www.example.com\tTXT\t3600\thello",
        "not a name\tA\t3600\t192.0.2.11",
    ]
    state = pipeline.open_batch(lines)
    assert state["stats"]["accepted"] == len(chain())
    assert state["stats"]["rejected"] == 4
    assert state["stats"]["reject_reasons"] == {
        "ttl": 1,
        "rdata": 1,
        "type": 1,
        "name": 1,
    }


def test_secure_chain_verdict():
    state = pipeline.open_batch(chain())
    verdict = pipeline.validate(state, {"name": "www.example.com", "rtype": "A", "at": INCEPTION + 10})
    assert verdict["ok"] is True
    assert verdict["status"] == "secure"
    assert verdict["reason"] == ""
    assert verdict["ttl"] == TTL
    expected = [
        key_tag("", ANCHOR_KEY),
        key_tag("com", "c0c0c0c0"),
        key_tag("example.com", "e1e1e1e1"),
        key_tag("www.example.com", "d1d1d1d1"),
    ]
    assert verdict["path"] == expected


def test_tampered_answer_is_bogus():
    lines = chain()
    swapped = [line for line in lines if not line.startswith("www.example.com\tA\t")]
    assert len(swapped) == len(lines) - 1
    swapped.append("www.example.com\tA\t3600\t192.0.2.99")
    state = pipeline.open_batch(swapped)
    verdict = pipeline.validate(state, {"name": "www.example.com", "rtype": "A", "at": INCEPTION + 10})
    assert verdict["ok"] is False
    assert verdict["status"] == "bogus"
    assert verdict["reason"] == "bad_sig"
    control = pipeline.validate(state, {"name": "empty.example.com", "rtype": "A", "at": INCEPTION + 10})
    assert control["status"] == "denied"


def test_denial_and_repeat_agree():
    state = pipeline.open_batch(chain(), capacity=2)
    spec = {"name": "empty.example.com", "rtype": "A", "at": INCEPTION + 10}
    first = pipeline.validate(state, spec)
    second = pipeline.validate(state, spec)
    assert first["status"] == "denied"
    assert first["ok"] is True
    assert second == first
    cold = pipeline.open_batch(chain(), capacity=0)
    assert pipeline.validate(cold, spec) == first


