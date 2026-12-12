"""Kismet import, alerts, background scanning and parser fuzzing. All identities are fictional; Kismet logs are built here, not captured."""

import random
import re
import sqlite3
import struct
import time

import pytest
from fastapi.testclient import TestClient

from firasa import scanner
from firasa.capture import InputError, load_bytes
from firasa.core import Store
from firasa.webapp import create_app
from tests.test_capture import BEACON, pcap, pcapng
from tests.test_scanner import RSN_PSK, ap, do_scan, fake_scan

KISMET_PACKETS = """CREATE TABLE packets (ts_sec INT, ts_usec INT, phyname TEXT, sourcemac TEXT, destmac TEXT, transmac TEXT, frequency REAL,
 devkey TEXT, lat REAL, lon REAL, alt REAL, speed REAL, heading REAL, packet_len INT, signal INT, datasource TEXT, dlt INT, packet BLOB, error INT, tags TEXT)"""


def kismet_log(tmp_path, rows, schema=KISMET_PACKETS):
    path = tmp_path / "synthetic.kismet"
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE KISMET (kismet_version TEXT, db_version INT, db_module TEXT)")
        c.execute(schema)
        for ts, phy, dlt, pkt in rows:
            c.execute(
                "INSERT INTO packets(ts_sec,ts_usec,phyname,datasource,dlt,packet,packet_len) VALUES(?,?,?,?,?,?,?)",
                (ts, 250000, phy, "5fe308bd-0000-0000-0000-000000000000", dlt, pkt, len(pkt or b"")),
            )
    return path.read_bytes()


RADIOTAP = b"\x00\x00\x08\x00\x00\x00\x00\x00"


def test_kismet_log_is_read_through_the_same_decoder(tmp_path):
    data = kismet_log(
        tmp_path,
        [(1760000001, "IEEE802.11", 127, RADIOTAP + BEACON), (1760000002, "IEEE802.11", 105, BEACON), (1760000003, "Bluetooth", 0, b"x")],
    )
    cap = load_bytes(data, "lab.kismet", "authorized-export")
    assert cap["stats"]["packets"] == 2 and cap["stats"]["observations"] == 2, "non-802.11 rows are not read"
    o = cap["observations"][0]
    assert o["ssid"] == "LAB" and o["bssid"] == "02:00:00:00:00:01" and o["channel"] == 6 and o["sensor"].startswith("kismet:")
    assert o["timestamp"] == pytest.approx(1760000001.25)


def test_kismet_rejects_logs_without_packets_and_damaged_rows(tmp_path):
    no_packets = tmp_path / "devices-only.kismet"
    with sqlite3.connect(no_packets) as c:
        c.execute("CREATE TABLE devices (devmac TEXT, device BLOB)")
    with pytest.raises(InputError, match="packet logging"):
        load_bytes(no_packets.read_bytes(), "x.kismet")
    view = tmp_path / "view.kismet"
    with sqlite3.connect(view) as c:
        c.execute("CREATE TABLE p (ts_sec INT, ts_usec INT, phyname TEXT, dlt INT, packet BLOB, datasource TEXT)")
        c.execute("CREATE VIEW packets AS SELECT * FROM p")
    with pytest.raises(InputError, match="packet logging"):
        load_bytes(view.read_bytes(), "x.kismet")  # a view could run arbitrary SQL; only real tables are read
    odd = kismet_log(
        tmp_path, [(1760000001, "IEEE802.11", 105, None), ("x", "IEEE802.11", 105, BEACON), (1760000002, "IEEE802.11", 999, BEACON)]
    )
    cap = load_bytes(odd, "x.kismet")
    assert cap["stats"]["observations"] == 0 and cap["stats"]["unsupported"] == 3
    with pytest.raises(InputError, match="Invalid Kismet"):
        load_bytes(b"SQLite format 3\x00" + b"\xff" * 200, "x.kismet")


def test_alerts_only_for_new_or_changed_flags(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:02", "LAB", None)])
    assert st.record_alerts(sid) == 1
    a = st.alerts()
    assert a["unread"] == 1 and a["alerts"][0]["bssid"] == "02:00:00:00:00:02" and a["alerts"][0]["codes"] == ["SECURITY_MISMATCH"]
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:02", "LAB", None)])
    assert st.record_alerts(sid) == 0, "the same flag in the next scan is not a new alert"
    assert st.mark_alerts_read() == 1 and st.alerts()["unread"] == 0


def test_background_scanner_runs_without_a_browser_and_raises_alerts(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "LAB")])
    monkeypatch.setattr(scanner, "scan", fake_scan([ap("02:00:00:00:00:01", "LAB"), ap("02:00:00:00:00:02", "LAB", None)]))
    real = scanner.live_scan
    monkeypatch.setattr(
        scanner,
        "live_scan",
        lambda store, sweeps, adapters: real(store, sweeps, adapters, sleep=lambda s: None, clock=lambda: 1_800_000_000.0),
    )
    c = TestClient(create_app(st), base_url="http://127.0.0.1:8765")
    c.headers["x-firasa-token"] = re.search(r'name="firasa-token" content="([^"]+)"', c.get("/").text).group(1)
    assert c.get("/api/autoscan").json()["enabled"] is False
    for bad in ({"enabled": "yes"}, {"interval_minutes": 0}, {"interval_minutes": 2.5}, {"sweeps": True}, {"adapters": "all"}):
        assert c.post("/api/autoscan", json=bad).status_code == 400, bad
    r = c.post("/api/autoscan", json={"enabled": True, "interval_minutes": 60, "sweeps": 2})
    assert r.status_code == 200 and r.json()["enabled"] is True
    deadline = time.time() + 10
    while time.time() < deadline and not c.get("/api/alerts").json()["unread"]:
        time.sleep(0.05)
    alerts = c.get("/api/alerts").json()
    assert alerts["unread"] == 1 and alerts["alerts"][0]["level"] == "strong"
    status = c.get("/api/autoscan").json()
    assert status["last_error"] is None and status["next_run"] > time.time() + 3000
    assert c.post("/api/alerts/read", json={"upto": alerts["alerts"][0]["id"]}).json()["marked"] == 1
    assert c.post("/api/autoscan", json={"enabled": False}).json()["enabled"] is False
    assert Store(tmp_path / "db.sqlite3").setting("autoscan")["interval_minutes"] == 60, "settings survive a restart"


def test_background_scan_reports_unavailable_scanning(tmp_path, monkeypatch):
    def unavailable(*a, **k):
        raise scanner.ScanUnavailable("No Wi-Fi here")

    monkeypatch.setattr(scanner, "live_scan", unavailable)
    app = create_app(Store(tmp_path / "db.sqlite3"))
    assert app.state.autoscan.run_once() is None and app.state.autoscan.last_error == "No Wi-Fi here"


# ---------------------------------------------------------------- fuzzing (fixed seed, stdlib only)

SEEDS = [pcap(), pcap(endian=">"), pcapng(), pcap(RADIOTAP + BEACON, 127)]


def mutate(rng, data):
    b = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.random()
        if op < 0.5 and b:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op < 0.7 and b:
            del b[rng.randrange(len(b)) :]
        elif op < 0.85:
            p = rng.randrange(len(b) + 1)
            b[p:p] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        else:
            p = rng.randrange(max(1, len(b) - 4))
            b[p : p + 4] = struct.pack("<I", rng.choice([0, 1, 0xFFFFFFFF, 0x7FFFFFFF, len(b)]))
    return bytes(b)


def test_capture_parser_never_crashes_on_mutated_input():
    rng = random.Random(20261212)
    outcomes = {"ok": 0, "rejected": 0}
    for i in range(3000):
        data = mutate(rng, SEEDS[i % len(SEEDS)])
        try:
            cap = load_bytes(data, "fuzz.pcap")
            assert cap["stats"]["observations"] == len(cap["observations"])
            outcomes["ok"] += 1
        except InputError:
            outcomes["rejected"] += 1
    assert outcomes["ok"] and outcomes["rejected"], outcomes


def test_kismet_reader_never_crashes_on_mutated_logs(tmp_path):
    base = kismet_log(tmp_path, [(1760000001, "IEEE802.11", 105, BEACON)])
    rng = random.Random(7)
    for _ in range(1500):
        data = bytearray(base)
        for _ in range(rng.randint(1, 20)):
            data[rng.randrange(16, len(data))] = rng.randrange(256)
        try:
            load_bytes(bytes(data), "fuzz.kismet")
        except InputError:
            pass


def test_scan_parsers_never_crash_on_random_input():
    rng = random.Random(42)
    for _ in range(3000):
        blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 120)))
        o, t = scanner.from_elements(
            bssid="02:00:00:00:00:01", ies=blob, freq_mhz=rng.choice([None, 2412, 5180, 5955, 9999]), rssi=rng.randint(-200, 50)
        )
        assert o["rssi"] is None or -128 <= o["rssi"] <= 0
        assert o["ssid"] is None or len(o["ssid"].encode()) <= 32
        scanner.fingerprint_hash(scanner.fingerprint(o, t))
    alphabet = "ab:\\\\0123456789 -MHz\n"
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        for o, _ in scanner.parse_nmcli(text, "default"):
            assert o["rssi"] is None or -100 <= o["rssi"] <= 0


def test_rsn_suites_in_scans_are_canonical():
    o, _ = ap("02:00:00:00:00:01", "LAB", RSN_PSK)
    assert o["security"] == "RSN:000fac04:000fac04:000fac02"
