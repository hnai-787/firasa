"""Evil-twin sign rules: false alarms the stakeholder review found, and the new signs. Identities are fictional."""

from firasa import scanner
from firasa.core import Store
from firasa.twins import analyse, skeleton
from tests.test_scanner import RSN_PSK, ap, do_scan, ie

WPA2 = "RSN:000fac04:000fac04:000fac02"
TRANSITION = "RSN:000fac04:000fac04:000fac02,000fac08"
SAE = "RSN:000fac04:000fac04:000fac08"
EMPTY = {"groups": [], "profiles": []}


def mk(
    bssid,
    name,
    security=WPA2,
    pmf="disabled",
    band="2.4 GHz",
    protocol="HT",
    vendor=("00101802",),
    scans=1,
    first=100.0,
    new=False,
    sweeps=(),
):
    fp = {
        "security": security,
        "pmf": pmf,
        "protocol": protocol,
        "vendor_elements": list(vendor),
        "beacon_interval": 100,
        "source": "raw-elements",
    }
    return {
        "bssid": bssid,
        "ssid": name,
        "hash": bssid[-2:],
        "fp": fp,
        "bands": [band],
        "scans_seen": scans,
        "first_seen": first,
        "new": new,
        "history": [],
        "sweeps": list(sweeps),
        "rssi": -50,
    }


def codes(nets, name):
    return {(s["code"], tuple(s["bssids"])) for n in nets if n["ssid"] == name for s in n["signs"]}


def test_dual_band_router_is_not_a_hardware_mismatch():
    nets = analyse(
        [mk("02:00:00:00:00:01", "Home", protocol="HT"), mk("02:00:00:00:00:02", "Home", protocol="HT,VHT,HE", band="5 GHz")], EMPTY
    )
    assert codes(nets, "Home") == set()


def test_mesh_of_equally_established_nodes_names_no_one():
    mesh = [mk(f"02:00:00:00:00:0{i}", "Mesh", vendor=(v,), scans=5) for i, v in ((1, "aaaaaaaa"), (2, "bbbbbbbb"), (3, "aaaaaaaa"))]
    assert codes(analyse(mesh, EMPTY), "Mesh") == set()


def test_newcomer_with_other_hardware_is_named_not_the_established_router():
    nets = analyse([mk("02:00:00:00:00:01", "Home", scans=6), mk("02:00:00:00:00:02", "Home", vendor=("0050f204",), new=True)], EMPTY)
    assert codes(nets, "Home") == {("HARDWARE_MISMATCH", ("02:00:00:00:00:02",))}


def test_6ghz_wpa3_only_radio_beside_transition_network_is_normal():
    nets = analyse(
        [
            mk("02:00:00:00:00:01", "Home", TRANSITION, "capable"),
            mk("02:00:00:00:00:02", "Home", SAE, "required", band="6 GHz", protocol="HE"),
        ],
        EMPTY,
    )
    assert codes(nets, "Home") == set()
    # The same SAE-only setting on 2.4 GHz is still compared.
    nets = analyse(
        [mk("02:00:00:00:00:01", "Home", TRANSITION, "capable", scans=4), mk("02:00:00:00:00:02", "Home", SAE, "required")], EMPTY
    )
    assert ("SECURITY_MISMATCH", ("02:00:00:00:00:02",)) in codes(nets, "Home")


def test_open_copy_on_a_first_scan_names_the_open_one():
    nets = analyse([mk("02:00:00:00:00:01", "Cafe Wifi"), mk("02:00:00:00:00:02", "Cafe Wifi", "open")], EMPTY)
    assert codes(nets, "Cafe Wifi") == {("SECURITY_MISMATCH", ("02:00:00:00:00:02",))}


def test_lookalikes_that_look_the_same_are_flagged_once():
    cyr = "Ноmе Nеt"  # Cyrillic Н, о, е
    assert skeleton(cyr) == skeleton("Home Net")
    nets = analyse([mk("02:00:00:00:00:01", "Home Net", first=1), mk("02:00:00:00:00:02", cyr, first=2)], EMPTY)
    assert codes(nets, "Home Net") == set()
    assert {c for c, _ in codes(nets, cyr)} == {"LOOKALIKE_NAME", "MIXED_ALPHABETS"}
    assert next(n for n in nets if n["ssid"] == cyr)["imitates"] == "Home Net"


def test_names_that_look_different_are_not_lookalikes():
    for a, b in (("Home", "home"), ("Guest-5G", "Guest_5G"), ("Café", "Cafè"), ("lol", "101")):
        nets = analyse([mk("02:00:00:00:00:01", a), mk("02:00:00:00:00:02", b)], EMPTY)
        assert all(not n["signs"] for n in nets), (a, b)


def test_arabic_names_are_compared_not_erased():
    urdu, arabic = "وائی فائی گھر", "وائي فائي گھر"  # Persian/Urdu yeh vs Arabic yeh
    assert skeleton(urdu) == skeleton(arabic) and skeleton(urdu)
    nets = analyse([mk("02:00:00:00:00:01", urdu, first=1), mk("02:00:00:00:00:02", arabic, first=5)], EMPTY)
    assert codes(nets, urdu) == set() and {c for c, _ in codes(nets, arabic)} == {"LOOKALIKE_NAME"}
    assert not any(n["signs"] for n in analyse([mk("02:00:00:00:00:01", "شبكة البيت"), mk("02:00:00:00:00:02", "شبكة العمل")], EMPTY))


def test_lookalike_of_inventory_name_flags_the_copy_even_if_seen_first():
    snap = {"groups": [{"ssid": "Office", "complete": False, "id": 1}], "profiles": []}
    nets = analyse([mk("02:00:00:00:00:01", "0ffice", first=1), mk("02:00:00:00:00:02", "Office", first=9)], snap)
    assert {c for c, _ in codes(nets, "0ffice")} == {"LOOKALIKE_NAME"} and {c for c, _ in codes(nets, "Office")} == {"UNAPPROVED"}


def test_same_address_on_two_channels_in_one_sweep_is_strong():
    a = mk("02:00:00:00:00:01", "Home", sweeps=[{"seen": 1.0, "channel": 6}, {"seen": 1.0, "channel": 11}, {"seen": 5.0, "channel": 6}])
    net = analyse([a], EMPTY)[0]
    assert net["level"] == "strong" and net["signs"][0]["code"] == "CLONED_ADDRESS" and "6, 11" in net["signs"][0]["text"]
    roam = mk("02:00:00:00:00:01", "Home", sweeps=[{"seen": 1.0, "channel": 6}, {"seen": 5.0, "channel": 11}])
    assert analyse([roam], EMPTY)[0]["level"] == "none", "a channel change between sweeps is normal"


def test_beacon_clock_disagreement():
    steady = mk("02:00:00:00:00:01", "Home", sweeps=[{"seen": t, "tsf_offset_ms": o} for t, o in ((1, 5.0), (5, 1600.0), (9, 80.0))])
    assert analyse([steady], EMPTY)[0]["level"] == "none", "measured drift of ~1.6 s stays quiet"
    two = mk("02:00:00:00:00:01", "Home", sweeps=[{"seen": 1, "tsf_offset_ms": 0.0}, {"seen": 5, "tsf_offset_ms": 3_600_000.0}])
    assert analyse([two], EMPTY)[0]["signs"][0]["code"] == "CLOCK_MISMATCH"


def test_acknowledged_neighbour_is_quiet_until_its_fingerprint_changes():
    pair = lambda: [mk("02:00:00:00:00:01", "Cafe Wifi", scans=4), mk("02:00:00:00:00:02", "Cafe Wifi", "open")]  # noqa: E731
    nets = analyse(pair(), EMPTY, acks={"02:00:00:00:00:02": {"hash": "02", "kind": "neighbour"}})
    assert nets[0]["level"] == "none" and nets[0]["aps"][1]["acknowledged"]["kind"] == "neighbour"
    nets = analyse(pair(), EMPTY, acks={"02:00:00:00:00:02": {"hash": "old", "kind": "neighbour"}})
    assert nets[0]["level"] == "strong"


# ---------------------------------------------------------------- through the store


def test_new_address_under_a_name_seen_before(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO")])
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO"), ap("02:00:00:00:00:0b", "FIRASA-DEMO")])
    net = st.scan_result(sid)["networks"][0]
    assert {(s["code"], tuple(s["bssids"])) for s in net["signs"]} == {("NEW_ADDRESS", ("02:00:00:00:00:0b",))}
    assert {a["bssid"]: a["flag"] for a in net["aps"]} == {"02:00:00:00:00:01": "none", "02:00:00:00:00:0b": "some"}
    # A third scan: the address is no longer new, and the operator marks it as a known neighbour.
    st.acknowledge("02:00:00:00:00:0b", "neighbour", "second router upstairs")
    sid = do_scan(st, monkeypatch, [ap("02:00:00:00:00:01", "FIRASA-DEMO"), ap("02:00:00:00:00:0b", "FIRASA-DEMO")])
    assert st.scan_result(sid)["networks"][0]["level"] == "none"
    assert next(a for a in st.access_points() if a["bssid"] == "02:00:00:00:00:0b")["acknowledged"]["note"] == "second router upstairs"


def test_clock_offsets_and_per_sighting_fingerprints_are_stored(tmp_path, monkeypatch):
    st = Store(tmp_path / "db.sqlite3")
    o, t = ap("02:00:00:00:00:01", "FIRASA-DEMO")
    weak_o, weak_t = ap("02:00:00:00:00:01", "FIRASA-DEMO", None)

    def run(sweeps, adapter_ids=None, sleep=None, clock=None, deadline=None):
        rows = [(o, {**t, "tsf_offset_ms": 10.0}), (weak_o, {**weak_t, "tsf_offset_ms": 7_200_000.0})]
        obs = [{**x, "timestamp": 1_800_000_000 + i, "packet": i + 1, "sensor": "scan:wlan0"} for i, (x, _) in enumerate(rows)]
        return obs, {i + 1: tr for i, (_, tr) in enumerate(rows)}, [{"id": "wlan0", "label": "Test", "state": "x"}], 2

    monkeypatch.setattr(scanner, "scan", run)
    sid = scanner.live_scan(st, 2, sleep=lambda s: None, clock=lambda: 1_800_000_000.0)
    with st.db() as c:
        assert c.execute("SELECT COUNT(DISTINCT fingerprint_id) FROM sightings").fetchone()[0] == 2, (
            "each sighting keeps its own fingerprint"
        )
    a = st.scan_result(sid)["networks"][0]
    assert {s["code"] for s in a["signs"]} >= {"CLOCK_MISMATCH"} and a["aps"][0]["tsf_spread_ms"] == 7_199_990.0


def test_reopening_an_old_database_adds_the_clock_column(tmp_path):
    import sqlite3

    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as c:
        c.execute(
            "CREATE TABLE sightings(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, fingerprint_id INTEGER NOT NULL, seen REAL NOT NULL, sensor TEXT NOT NULL, rssi INTEGER, channel INTEGER, band TEXT)"
        )
    Store(path)
    with sqlite3.connect(path) as c:
        assert "tsf_offset_ms" in {r[1] for r in c.execute("PRAGMA table_info(sightings)")}


def test_non_utf8_name_is_kept_for_comparison():
    o, t = scanner.from_elements(bssid="02:00:00:00:00:01", ies=ie(0, b"Caf\xe9") + ie(48, RSN_PSK), freq_mhz=2412, capability=0x11)
    assert o["ssid"] == "Caf\\xe9" and t["ssid_encoding"] == "non-utf-8"
    o, _ = scanner.from_elements(bssid="02:00:00:00:00:01", ies=ie(0, b"\x00\x00"), freq_mhz=2412)
    assert o["ssid"] is None, "an all-zero name is a hidden network"


def test_vendor_element_types_that_rotate_are_not_a_change():
    """Measured on a real AP: one Realtek element type appears in some frames and not others."""
    a = mk("02:00:00:00:00:01", "Home", vendor=("0050f201", "00e04c02"))
    a["history"] = [{"hash": "old", "data": {**a["fp"], "vendor_elements": ["0050f201", "00e04c02", "00e04c05"]}, "first_seen": 1}]
    assert analyse([a], EMPTY)[0]["level"] == "none"
    o1, _ = scanner.from_elements(
        bssid="02:00:00:00:00:01", ies=ie(221, bytes.fromhex("00e04c0200")) + ie(221, bytes.fromhex("0050f20400"))
    )
    assert _["vendor_elements"] == ["0050f2", "00e04c"] and _["wps"] is True
