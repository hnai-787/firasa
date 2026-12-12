"""Live-scan parsing, fingerprint storage and evil-twin signs. All identities are fictional (02:00:… addresses)."""

import re
import sqlite3
import pytest
from fastapi.testclient import TestClient
from firasa import scanner
from firasa.core import Store
from firasa.webapp import create_app


def ie(tag, body):
    return bytes([tag, len(body)]) + body


RSN_PSK_PMF_REQUIRED = bytes.fromhex("0100000fac040100000fac040100000fac02c000")
RSN_PSK = bytes.fromhex("0100000fac040100000fac040100000fac020000")


def elements(name, rsn=None, vendor=b"\x00\x10\x18\x02", ht=True, channel=6):
    out = (
        ie(0, name.encode())
        + ie(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x24]))
        + ie(3, bytes([channel]))
        + ie(7, b"GBI")
        + ie(221, vendor + b"\x00")
    )
    if rsn:
        out += ie(48, rsn)
    if ht:
        out += ie(45, bytes(26))
    return out


def ap(bssid, name, rsn=RSN_PSK, cap=0x0411, **kw):
    return scanner.from_elements(
        bssid=bssid, ies=elements(name, rsn, **kw), freq_mhz=2437, rssi=-50, beacon_interval=100, capability=cap if rsn else 0x0401
    )


def test_raw_elements_become_observation_and_fingerprint():
    o, t = ap("02:00:00:00:00:01", "FIRASA-DEMO", RSN_PSK_PMF_REQUIRED)
    assert o["ssid"] == "FIRASA-DEMO" and o["security"] == "RSN:000fac04:000fac04:000fac02" and o["pmf"] == "required"
    assert o["protocol"] == "HT" and o["channel"] == 6 and o["beacon_interval"] == 100 and o["quality"] == "adequate"
    assert t["rates"] == [2, 4, 11, 22, 36] and t["basic_rates"] == [2, 4, 11, 22] and t["country"] == "GB" and t["band"] == "2.4 GHz"
    fp = scanner.fingerprint({**o, "rssi": -80, "channel": 11}, t)
    assert scanner.fingerprint_hash(fp) == scanner.fingerprint_hash(scanner.fingerprint(o, t)), "signal and channel are not identity"
    open_o, _ = ap("02:00:00:00:00:02", "FIRASA-DEMO", None)
    assert open_o["security"] == "open" and open_o["pmf"] == "disabled"


def test_truncated_elements_do_not_crash():
    o, _ = scanner.from_elements(bssid="02:00:00:00:00:03", ies=elements("X", RSN_PSK)[:-5] + b"\x30\x20\x01", freq_mhz=5180)
    assert o["bssid"] == "02:00:00:00:00:03" and o["channel"] == 6


def test_nmcli_parser_unescapes_and_bounds():
    nm = "FIRASA-DEMO:02\\:00\\:00\\:00\\:00\\:01:6:2437 MHz:70:WPA2\n:02\\:00\\:00\\:00\\:00\\:07:1:2412 MHz:20:--\nA\\\\B\\:C:02\\:00\\:00\\:00\\:00\\:08:6:2437 MHz:999:WPA2\n"
    rows = scanner.parse_nmcli(nm, "default")
    assert [(o["ssid"], o["bssid"], o["security"]) for o, _ in rows] == [
        ("FIRASA-DEMO", "02:00:00:00:00:01", None),
        (None, "02:00:00:00:00:07", "open"),
        ("A\\B:C", "02:00:00:00:00:08", None),
    ]
    assert rows[0][0]["rssi"] == -65 and rows[2][0]["rssi"] is None, "signal above 100% is rejected"


def fake_scan(aps):
    def run(sweeps, adapter_ids=None, sleep=None, clock=None, deadline=None):
        obs, traits = [], {}
        for s in range(sweeps):
            for o, t in aps:
                obs.append({**o, "timestamp": 1_800_000_000 + s, "packet": len(obs) + 1, "sensor": "scan:wlan0"})
                traits[len(obs)] = t
        return obs, traits, [{"id": "wlan0", "label": "Test adapter", "state": "disconnected"}], sweeps

    return run


def do_scan(store, monkeypatch, aps, sweeps=3):
    monkeypatch.setattr(scanner, "scan", fake_scan(aps))
    monkeypatch.setattr(scanner, "backend_status", lambda: {"available": True, "backend": "test", "adapters": []})
    return scanner.live_scan(store, sweeps, sleep=lambda s: None, clock=lambda: 1_800_000_000.0)


def test_open_twin_is_a_strong_sign_and_fingerprints_are_stored_once(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    sid = do_scan(
        st,
        monkeypatch,
        [ap("02:00:00:00:00:01", "FIRASA-DEMO"), ap("02:00:00:00:00:02", "FIRASA-DEMO", None), ap("02:00:00:00:00:03", "CAFE")],
    )
    r = st.scan_result(sid)
    assert r["counts"] == {"aps": 3, "networks": 2, "strong": 1, "some": 0, "new": 3}
    twin = r["networks"][0]
    assert twin["ssid"] == "FIRASA-DEMO" and twin["level"] == "strong" and twin["signs"][0]["code"] == "SECURITY_MISMATCH"
    assert "Open (no password)" in twin["signs"][0]["text"] and r["scan"]["run_id"] is None, "no inventory: no assessment run"
    with st.db() as c:
        assert c.execute("SELECT COUNT(*) FROM fingerprints").fetchone()[0] == 3
        assert c.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 9
        for table in ("scans", "fingerprints", "sightings"):
            with pytest.raises(sqlite3.DatabaseError):
                c.execute(f"DELETE FROM {table}")


def test_inventory_turns_unknown_address_into_strong_sign_and_creates_run(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    st.add_group({"ssid": "FIRASA-DEMO", "complete": True, "operator": "test", "source": "test record", "effective_at": 1})
    st.add_profile(
        {
            "ssid": "FIRASA-DEMO",
            "bssid": "02:00:00:00:00:01",
            "operator": "test",
            "source": "test record",
            "effective_at": 1,
            "security": "RSN:000fac04:000fac04:000fac02",
            "pmf": "disabled",
            "channel": 6,
        }
    )
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO"), ap("02:00:00:00:00:09", "FIRASA-DEMO")])
    r = st.scan_result(sid)
    net = r["networks"][0]
    assert net["level"] == "strong" and net["inventory"] == "complete"
    assert {s["code"] for s in net["signs"]} == {"UNAPPROVED"} and net["signs"][0]["bssids"] == ["02:00:00:00:00:09"]
    flags = {a["bssid"]: (a["inventory"], a["flag"]) for a in net["aps"]}
    assert flags == {"02:00:00:00:00:01": ("approved", "none"), "02:00:00:00:00:09": ("not approved", "strong")}
    run = st.run(r["scan"]["run_id"])
    assert run["provenance"] == "live-scan" and {e["verdict"] for e in run["output"]["events"]} == {"consistent", "suspicious"}


def test_weaker_fingerprint_on_known_address_and_lookalike_name(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO", RSN_PSK_PMF_REQUIRED)])
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO", None), ap("02:00:00:00:00:04", "F1RASA-DEMO")])
    r = st.scan_result(sid)
    by = {n["ssid"]: n for n in r["networks"]}
    changed = by["FIRASA-DEMO"]["signs"][0]
    assert changed["code"] == "FINGERPRINT_CHANGED" and changed["level"] == "strong" and "weaker" in changed["text"]
    assert by["F1RASA-DEMO"]["signs"][0]["code"] == "LOOKALIKE_NAME" and by["F1RASA-DEMO"]["level"] == "some"
    hist = st.access_point("02:00:00:00:00:01")
    assert len(hist["fingerprints"]) == 2 and len(hist["recent"]) == 6
    assert {a["bssid"]: a["versions"] for a in st.access_points()} == {"02:00:00:00:00:01": 2, "02:00:00:00:00:04": 1}


def test_scan_api_requires_token_and_reports_unavailable(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    c = TestClient(create_app(st), base_url="http://127.0.0.1:8765")
    token = re.search(r'name="firasa-token" content="([^"]+)"', c.get("/").text).group(1)
    assert c.post("/api/scan", json={}).status_code == 403
    assert c.get("/api/scans/latest").status_code == 403, "reads need the session token too"
    c.headers["x-firasa-token"] = token

    def unavailable(*a, **k):
        raise scanner.ScanUnavailable("No Wi-Fi here")

    monkeypatch.setattr(scanner, "scan", unavailable)
    monkeypatch.setattr(scanner, "backend_status", lambda: {"available": False, "backend": None, "adapters": [], "reason": "No Wi-Fi here"})
    r = c.post("/api/scan", json={}, headers={"x-firasa-token": token})
    assert r.status_code == 503 and r.json()["detail"] == "No Wi-Fi here"
    assert c.get("/api/scan/status").json()["available"] is False
    assert c.get("/api/scans/latest").json()["scan"] is None
    monkeypatch.setattr(scanner, "scan", fake_scan([ap("02:00:00:00:00:01", "FIRASA-DEMO")]))
    real = scanner.live_scan
    monkeypatch.setattr(scanner, "backend_status", lambda: {"available": True, "backend": "test", "adapters": []})
    monkeypatch.setattr(
        scanner,
        "live_scan",
        lambda store, sweeps, adapters: real(store, sweeps, adapters, sleep=lambda s: None, clock=lambda: 1_800_000_000.0),
    )
    r = c.post("/api/scan", json={"sweeps": 2}, headers={"x-firasa-token": token})
    assert r.status_code == 200 and r.json()["counts"]["aps"] == 1
    assert c.get("/api/aps/02:00:00:00:00:01").json()["bssid"] == "02:00:00:00:00:01"
    assert c.post("/api/scan", json={"adapters": "all"}, headers={"x-firasa-token": token}).status_code == 400


RSN_TKIP_MIXED = bytes.fromhex("0100000fac020200000fac02000fac040100000fac020000")


def test_cipher_difference_flags_only_the_unapproved_copy(tmp_path, monkeypatch):
    """Mirrors the live hotspot test: router allows TKIP, the copy is CCMP-only with other vendor tags."""
    st = Store(tmp_path / "db.sqlite3")
    st.add_group({"ssid": "FIRASA-DEMO", "complete": True, "operator": "test", "source": "test record", "effective_at": 1})
    st.add_profile(
        {
            "ssid": "FIRASA-DEMO",
            "bssid": "02:00:00:00:00:01",
            "operator": "test",
            "source": "test record",
            "effective_at": 1,
            "security": "RSN:000fac02:000fac02,000fac04:000fac02",
            "pmf": "disabled",
        }
    )
    sid = do_scan(
        st,
        monkeypatch,
        [ap("02:00:00:00:00:01", "FIRASA-DEMO", RSN_TKIP_MIXED), ap("02:00:00:00:00:0a", "FIRASA-DEMO", vendor=bytes.fromhex("0050f204"))],
    )
    net = st.scan_result(sid)["networks"][0]
    assert {(s["code"], s["level"]) for s in net["signs"]} == {("UNAPPROVED", "strong"), ("SECURITY_MISMATCH", "some")}
    assert all(s["bssids"] == ["02:00:00:00:00:0a"] for s in net["signs"])
    assert {a["bssid"]: a["flag"] for a in net["aps"]} == {"02:00:00:00:00:01": "none", "02:00:00:00:00:0a": "strong"}
