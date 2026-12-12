"""Retention, governed purge, forget, and data minimisation for live scans. Identities are fictional."""

import json
import time
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from firasa import scanner
from firasa.core import Store
from firasa.webapp import create_app
from tests.test_scanner import ap, fake_scan

DAY = 86400


def scan_at(st, monkeypatch, t, aps):
    monkeypatch.setattr(scanner, "scan", fake_scan(aps))
    real = fake_scan(aps)

    def shifted(sweeps, adapter_ids=None, sleep=None, clock=None, deadline=None):
        obs, traits, used, done = real(sweeps)
        return [{**o, "timestamp": o["timestamp"] - 1_800_000_000 + t} for o in obs], traits, used, done

    monkeypatch.setattr(scanner, "scan", shifted)
    return scanner.live_scan(st, 2, sleep=lambda s: None, clock=lambda: float(t))


def counts(st):
    with st.db() as c:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("scans", "sightings", "fingerprints", "runs", "acks")}


def test_records_stay_append_only_outside_a_purge(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    st.add_group({"ssid": "LAB", "complete": False, "operator": "t", "source": "t", "effective_at": 1})
    st.add_profile(
        {
            "ssid": "LAB",
            "bssid": "02:00:00:00:00:01",
            "operator": "t",
            "source": "t",
            "effective_at": 1,
            "security": "RSN:000fac04:000fac04:000fac02",
            "pmf": "disabled",
        }
    )
    scan_at(st, monkeypatch, 1_700_000_000, [ap("02:00:00:00:00:01", "LAB")])
    st.purge(100_000)  # deletes nothing (cutoff far in the past) but records a tombstone row
    with st.db() as c:
        for t in ("scans", "fingerprints", "sightings", "runs", "profiles", "groups", "purges"):
            with pytest.raises(sqlite3.DatabaseError):
                c.execute(f"DELETE FROM {t}")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE sightings SET rssi=0")


def test_retention_deletes_only_expired_scan_data(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    assert st.retention_days() == 90
    old, new = 1_700_000_000, 1_700_000_000 + 100 * DAY
    scan_at(st, monkeypatch, old, [ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:02", "GONE")])
    st.acknowledge("02:00:00:00:00:02", "neighbour")
    scan_at(st, monkeypatch, new, [ap("02:00:00:00:00:01", "LAB")])
    before = counts(st)
    r = st.purge(at=new + 60)
    assert r["deleted"] == {"sightings": 4, "scans": 1, "fingerprints": 1, "acknowledgements": 1, "alerts": 0, "runs": 0}
    after = counts(st)
    assert after["scans"] == before["scans"] - 1 and after["sightings"] == 2 and after["acks"] == 0
    assert [a["bssid"] for a in st.access_points()] == ["02:00:00:00:00:01"], "the address seen recently keeps its fingerprint"
    assert st.purges()[0]["kind"] == "retention" and st.purges()[0]["counts"] == r["deleted"]
    assert st.purge(0)["deleted"] == {}, "0 days keeps everything"


def test_live_scan_runs_keep_only_protected_networks_and_expire(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    st.add_group({"ssid": "LAB", "complete": False, "operator": "t", "source": "t", "effective_at": 1})
    sid = scan_at(st, monkeypatch, 1_700_000_000, [ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:09", "NEIGHBOUR")])
    run = st.run(st.scan_result(sid)["scan"]["run_id"])
    assert {o["ssid"] for o in run["input"]["observations"]} == {"LAB"}, "neighbours are not stored in the assessment record"
    assert st.replay(run["id"])["match"]
    st.set_retention_days(30)
    r = st.purge(at=time.time() + 31 * DAY)  # runs carry the wall-clock time they were created
    assert r["deleted"]["runs"] == 1 and r["deleted"]["scans"] == 1 and not st.runs()


def test_runs_with_review_candidates_are_never_purged(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    st.add_group({"ssid": "FIRASA-DEMO", "complete": False, "operator": "t", "source": "t", "effective_at": 1})
    st.add_profile(
        {
            "ssid": "FIRASA-DEMO",
            "bssid": "02:00:00:00:00:01",
            "operator": "t",
            "source": "t",
            "effective_at": 1,
            "security": "open",
            "pmf": "disabled",
        }
    )
    scan_at(st, monkeypatch, 1_700_000_000, [ap("02:00:00:00:00:01", "FIRASA-DEMO")])
    assert st.candidates(), "a protected AP with changed security creates a review candidate"
    r = st.purge(at=1_700_000_000 + 365 * DAY)
    assert r["deleted"]["runs"] == 0 and len(st.runs()) == 1 and r["deleted"]["scans"] == 1


def test_forget_removes_one_access_point_and_logs_no_address(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    scan_at(st, monkeypatch, 1_700_000_000, [ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:02", "LAB")])
    st.acknowledge("02:00:00:00:00:02", "neighbour", "next door")
    r = st.forget("02:00:00:00:00:02")
    assert r["deleted"] == {"sightings": 2, "fingerprints": 1, "acknowledgements": 1, "alerts": 0}
    assert [a["bssid"] for a in st.access_points()] == ["02:00:00:00:00:01"]
    assert "02:00:00:00:00:02" not in json.dumps(st.purges())
    with pytest.raises(Exception, match="not seen"):
        st.forget("02:00:00:00:00:02")


def test_crashed_purge_does_not_leave_deletes_enabled(tmp_path, monkeypatch):
    path = tmp_path / "db.sqlite3"
    st = Store(path)
    scan_at(st, monkeypatch, 1_700_000_000, [ap("02:00:00:00:00:01", "LAB")])
    with sqlite3.connect(path) as c:
        c.execute("INSERT INTO purge_lock(id,reason) VALUES(1,'crash')")
    Store(path)
    with st.db() as c, pytest.raises(sqlite3.DatabaseError):
        c.execute("DELETE FROM sightings")


def test_settings_api(tmp_path):
    st = Store(tmp_path / "db.sqlite3")
    c = TestClient(create_app(st), base_url="http://127.0.0.1:8765")
    c.headers["x-firasa-token"] = re.search(r'name="firasa-token" content="([^"]+)"', c.get("/").text).group(1)
    assert c.get("/api/settings").json()["retention_days"] == 90
    for bad in (-1, 3651, 1.5, "30", True):
        assert c.post("/api/settings", json={"retention_days": bad}).status_code == 400, bad
    r = c.post("/api/settings", json={"retention_days": 14})
    assert r.status_code == 200 and r.json()["retention_days"] == 14 and st.retention_days() == 14
    assert c.post("/api/aps/02:00:00:00:00:01/forget", json={}).status_code == 404
