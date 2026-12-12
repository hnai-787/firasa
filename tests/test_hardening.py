"""Scan failures, input limits and the scan window (review findings from QA and Security)."""

import json
import re
import subprocess

import pytest
from fastapi.testclient import TestClient

from firasa import scanner
from firasa.capture import InputError, load_bytes
from firasa.core import Store
from firasa.webapp import create_app


def client(tmp_path):
    c = TestClient(create_app(Store(tmp_path / "db.sqlite3")), base_url="http://127.0.0.1:8765")
    c.headers["x-firasa-token"] = re.search(r'name="firasa-token" content="([^"]+)"', c.get("/").text).group(1)
    return c


@pytest.mark.parametrize("sweeps", [True, 0, 7, 2.0, "3", None])
def test_bad_sweeps_are_rejected_with_400(tmp_path, monkeypatch, sweeps):
    monkeypatch.setattr(scanner, "scan", lambda *a, **k: pytest.fail("must not scan"))
    r = client(tmp_path).post("/api/scan", json={"sweeps": sweeps})
    assert r.status_code == 400 and "Sweeps" in r.json()["detail"]


def test_open_paths_and_token_paths(tmp_path):
    c = client(tmp_path)
    token = c.headers.pop("x-firasa-token")
    for path in ("/", "/favicon.svg", "/healthz"):
        assert c.get(path).status_code == 200, path
    for path in ("/api/scans", "/api/aps", "/api/inventory", "/api/runs", "/api/candidates", "/api/scan/status"):
        assert c.get(path).status_code == 403, path
        assert c.get(path, headers={"x-firasa-token": token}).status_code == 200, path


def test_import_limits(tmp_path):
    c = client(tmp_path)
    big = b'{"observations":[' + b" " * (4 * 1024 * 1024) + b"]}"
    assert c.post("/api/import?name=x.json", content=big).status_code == 413
    with pytest.raises(InputError, match="4 MiB"):
        load_bytes(big, "x.json")
    assert c.post("/api/import?name=" + "a" * 201 + ".json", content=b"{}").status_code == 400


def _linux(monkeypatch, run):
    monkeypatch.setattr(scanner.platform, "system", lambda: "Linux")
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/nmcli")
    monkeypatch.setattr(scanner.subprocess, "run", run)


def test_nmcli_failures_become_scan_unavailable(monkeypatch):
    _linux(monkeypatch, lambda *a, **k: subprocess.CompletedProcess(a, 10, "", "Error: Wi-Fi radio is disabled\n"))
    with pytest.raises(scanner.ScanUnavailable, match="radio is disabled"):
        scanner.scan(1, sleep=lambda s: None)

    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("nmcli", 30)

    _linux(monkeypatch, timeout)
    with pytest.raises(scanner.ScanUnavailable, match="30 seconds"):
        scanner.scan(1, sleep=lambda s: None)

    def missing(*a, **k):
        raise FileNotFoundError("nmcli")

    _linux(monkeypatch, missing)
    with pytest.raises(scanner.ScanUnavailable, match="Could not run nmcli"):
        scanner.scan(1, sleep=lambda s: None)


def test_scan_stops_before_the_window_ends(monkeypatch):
    t = [1000.0]
    line = "NET:02\\:00\\:00\\:00\\:00\\:01:6:2437 MHz:70:WPA2\n"

    def slow(*a, **k):
        t[0] += 9  # a slow adapter: each sweep takes 9 s instead of ~4.5 s
        return subprocess.CompletedProcess(a, 0, line, "")

    _linux(monkeypatch, slow)
    obs, traits, used, done = scanner.scan(6, sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0], deadline=1029.75)
    assert done == 2 and t[0] <= 1029.75, "the third sweep would have run past the window, so it is skipped"
    assert len(obs) == 2 and set(traits) == {1, 2}


def test_live_scan_waits_for_a_fresh_window_and_records_sweeps_done(tmp_path, monkeypatch):
    t = [1_800_000_020.0]  # 10 s left in the window: a 3-sweep scan (13.5 s) waits for the next one
    seen = {}

    def fake(sweeps, adapter_ids=None, sleep=None, clock=None, deadline=None):
        seen.update(start=clock(), deadline=deadline)
        return [], {}, [{"id": "x", "label": "x", "state": "x"}], 1

    monkeypatch.setattr(scanner, "scan", fake)
    st = Store(tmp_path / "db.sqlite3")
    sid = scanner.live_scan(st, 3, sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0])
    assert seen["start"] >= 1_800_000_030 and seen["deadline"] < 1_800_000_060
    assert st.scans()[0]["sweeps"] == 1 and sid == 1


def test_nmcli_parsed_rows_survive_odd_input():
    rows = scanner.parse_nmcli("garbage\n::::::\nX:not-a-mac:1:2412 MHz:50:WPA2\n" + json.dumps("x"), "default")
    assert rows == []
