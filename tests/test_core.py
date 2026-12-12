import json
import sqlite3
import time
import pytest
from firasa.capture import load_bytes, InputError
from firasa.core import Store, export_csv
from firasa.demo import GROUP, PROFILE, BASE, example


def cap(c="C0", provenance="synthetic", modify=None):
    data = example(c)
    data["provenance"] = provenance
    if modify:
        modify(data)
    return load_bytes(json.dumps(data).encode(), c + ".json", provenance)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite3")
    s.add_group(GROUP)
    s.add_profile(PROFILE)
    s.add_profile({**PROFILE, "bssid": "02:00:00:00:00:02"})
    return s


def verdict(s, c, **kw):
    return s.run(s.analyze(cap(c, **kw)))["output"]["events"][0]["verdict"]


@pytest.mark.parametrize(
    "condition,expected",
    [
        ("C0", "consistent"),
        ("C1", "inconclusive"),
        ("C2", "suspicious"),
        ("C3", "suspicious"),
        ("C4", "suspicious"),
        ("C5", "consistent"),
        ("C6", "inconclusive"),
    ],
)
def test_conditions(store, condition, expected):
    assert verdict(store, condition) == expected


def test_multiple_aps(store):
    r = store.run(store.analyze(cap()))
    assert len(r["output"]["events"]) == 2
    assert r["output"]["counts"]["consistent"] == 2


def test_synthetic_never_promotes(store):
    store.analyze(cap("C1"))
    assert store.candidates() == []
    assert len(store.inventory()["profiles"]) == 2


def test_drift_approval_and_replay(store):
    run = store.analyze(cap("C1", "recorded"))
    c = store.candidates()[0]
    assert c["status"] == "pending"
    assert len(store.inventory()["profiles"]) == 2
    p = {**PROFILE, "channel": 44, "effective_at": BASE + 60}
    approved = store.review(c["id"], {"decision": "approved", "operator": "Tester", "source": "Independent test record", "profile": p})
    assert approved
    assert len(store.inventory()["profiles"]) == 3
    assert verdict(store, "C1") == "consistent"
    assert store.replay(run)["match"]
    with pytest.raises(InputError):
        store.review(c["id"], {"decision": "rejected", "operator": "Tester", "source": "record"})


def test_reject(store):
    store.analyze(cap("C1", "recorded"))
    c = store.candidates()[0]
    store.review(c["id"], {"decision": "rejected", "operator": "tester", "source": "test record"})
    assert store.candidates()[0]["status"] == "rejected"
    assert verdict(store, "C1") == "inconclusive"


def test_stale_review(store):
    store.analyze(cap("C1", "recorded"))
    c = store.candidates()[0]
    store.add_profile({**PROFILE, "channel": 40, "effective_at": BASE + 60})
    with pytest.raises(InputError):
        store.review(
            c["id"],
            {"decision": "approved", "operator": "t", "source": "r", "profile": {**PROFILE, "channel": 44, "effective_at": BASE + 60}},
        )


def test_past_knowledge(store):
    before = store.inventory()["as_of"]
    time.sleep(0.05)
    store.add_profile({**PROFILE, "channel": 44, "effective_at": BASE + 60})
    r = store.run(store.analyze(cap("C1"), before))
    assert r["output"]["events"][0]["verdict"] == "inconclusive"


def test_append_only(store):
    with pytest.raises(sqlite3.IntegrityError):
        with store.db() as c:
            c.execute("UPDATE profiles SET effective=0")


def test_no_match_from_missing_data(store):
    def change(d):
        for r in d["observations"]:
            r["security"] = None

    assert verdict(store, "C5", modify=change) == "inconclusive"


def test_partial_coverage_preserves_positive_conflict(store):
    def change(d):
        d["coverage_intervals"] = [
            {"start": BASE + 240, "end": BASE + 245, "channel": 36, "sensor": "synthetic", "status": "gap", "source": "test log"}
        ]

    r = store.run(store.analyze(cap("C4", modify=change)))
    e = r["output"]["events"][0]
    assert e["coverage"] == "declared-gap"
    assert e["verdict"] == "suspicious"


def test_unknown_group_ignored(store):
    def change(d):
        for row in d["observations"]:
            row["ssid"] = "Other"

    r = store.run(store.analyze(cap("C0", modify=change)))
    assert not r["output"]["events"]
    assert r["output"]["outside_scope_observations"] == 6


def test_dedupe(store):
    d = cap("C0")
    assert store.analyze(d, dedupe=True) == store.analyze(d, dedupe=True)


def test_csv_formula(store):
    name = "=Test"
    store.add_group({**GROUP, "ssid": name})
    store.add_profile({**PROFILE, "ssid": name})

    def change(d):
        for row in d["observations"]:
            row["ssid"] = name

    r = store.run(store.analyze(cap("C5", modify=change)))
    assert "'=Test" in export_csv(r)


def test_invalid_profile(store):
    with pytest.raises(InputError):
        store.add_profile({**PROFILE, "bssid": "invalid"})


def test_duplicate_refs():
    d = example("C0")
    d["observations"].append(d["observations"][0])
    with pytest.raises(InputError):
        load_bytes(json.dumps(d).encode(), "x.json")
