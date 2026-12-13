"""Regression tests for defects found during independent local acceptance (local-verification/REPORT.md)."""

import asyncio
import json
import sqlite3
from importlib.resources import files
from fastapi.testclient import TestClient
from firasa.core import Store
from firasa.demo import seed
from firasa.evaluation import evaluate
from firasa.webapp import create_app

LOCAL = "http://127.0.0.1:8765"


def client(tmp_path, demo=False):
    store = Store(tmp_path / "db.sqlite3")
    if demo:
        seed(store)
    return TestClient(create_app(store), base_url=LOCAL)


def test_d1_ui_served_as_utf8_independent_of_locale(tmp_path):
    # D1: ui.html was read with the platform default encoding (cp1252 on Windows) -> mojibake.
    page = client(tmp_path).get("/")
    # Git may check ui.html out with CRLF on Windows; the server serves it with LF line endings.
    expected = files("firasa").joinpath("ui.html").read_bytes().decode("utf-8").replace("\r\n", "\n")
    token = page.text.split('name="firasa-token" content="', 1)[1].split('"', 1)[0]
    assert page.text == expected.replace("__LOCAL_TOKEN__", token)
    assert "FiRasa · Evil-twin scanner" in page.text and "Â" not in page.text


def test_d1_manifest_read_as_utf8(tmp_path):
    # D1: evaluation manifest was read with the platform default encoding.
    from firasa.demo import example

    store = Store(tmp_path / "db.sqlite3")
    seed(store)
    (tmp_path / "C2.json").write_text(json.dumps(example("C2")), encoding="utf-8")
    manifest = {
        "notice": "Synthetic — non-ASCII text ✓ Á (0xC3 0x81 is undecodable as cp1252)",
        "sessions": [{"id": "C2", "file": "C2.json", "partition": "test", "label": "suspicious", "authorized_ap_hours": 0}],
    }
    (tmp_path / "m.json").write_bytes(json.dumps(manifest, ensure_ascii=False).encode("utf-8"))
    assert evaluate(tmp_path / "m.json", store)["provenance"] == "synthetic"


def test_d2_test_only_hostname_not_trusted(tmp_path):
    # D2: production allowlist accepted Host: testserver (single-label name; rebinding/LLMNR risk).
    c = client(tmp_path)
    for host in ("testserver", "testserver:8765", "evil.example", "127.0.0.1.evil.example", "localhost."):
        assert c.get("/healthz", headers={"host": host}).status_code == 403, host
    for host in ("127.0.0.1", "127.0.0.1:8765", "127.0.0.1:18765", "localhost:8765", "LOCALHOST:8765", "[::1]:8765"):
        assert c.get("/healthz", headers={"host": host}).status_code == 200, host


def test_d2_mutation_origin_must_match_validated_host(tmp_path):
    c = client(tmp_path)
    token = c.get("/").text.split('name="firasa-token" content="', 1)[1].split('"', 1)[0]
    h = {"x-firasa-token": token}
    assert c.post("/api/groups", json={}, headers={**h, "origin": "http://localhost:8765"}).status_code == 403
    assert c.post("/api/groups", json={}, headers={**h, "origin": "null"}).status_code == 403
    assert c.post("/api/groups", json={}, headers={**h, "origin": LOCAL}).status_code == 400  # passed guard, invalid body


def test_d3_missing_run_is_404(tmp_path):
    c = client(tmp_path, demo=True)
    c.headers["x-firasa-token"] = c.get("/").text.split('name="firasa-token" content="', 1)[1].split('"', 1)[0]
    assert c.get("/api/runs/999").status_code == 404
    assert c.get("/api/runs/999/replay").status_code == 404
    assert c.get("/api/runs/999/export/json").status_code == 404
    assert c.get("/api/runs/1").status_code == 200


def _raw_asgi(app, path, host):
    """Send a request whose target is not origin-form (as uvicorn/h11 will pass through)."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", host.encode())],
        "client": ("127.0.0.1", 5000),
        "server": ("127.0.0.1", 8765),
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


def test_d4_host_guard_not_bypassed_by_request_target(tmp_path):
    # D4: guard used request.url.hostname, which a non-'/' request-target can rewrite (CVE-2026-54282 class).
    app = create_app(Store(tmp_path / "db.sqlite3"))
    assert _raw_asgi(app, "@127.0.0.1/api/runs", "evil.example") == 403
    assert _raw_asgi(app, "@localhost/healthz", "evil.example:8765") == 403
    assert _raw_asgi(app, "/healthz", "127.0.0.1:8765") == 200


def test_d6_damaged_database_reports_unhealthy(tmp_path):
    # D6: a QA volume lost run records at the storage layer (runs root reverted, child pages orphaned),
    # yet /healthz stayed 200 and the API silently returned no runs.
    path = tmp_path / "db.sqlite3"
    store = Store(path)
    seed(store)
    assert store.integrity() == []
    assert client(tmp_path).get("/healthz").status_code == 200
    with sqlite3.connect(path) as c:
        root = c.execute("SELECT rootpage FROM sqlite_master WHERE name='runs'").fetchone()[0]
        page_size = c.execute("PRAGMA page_size").fetchone()[0]
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    data = bytearray(path.read_bytes())
    off = (root - 1) * page_size
    assert data[off] == 0x05, "runs root must be an interior page for this scenario"
    # Rewrite the root as a valid, empty table leaf; its former children become orphaned pages.
    data[off : off + 8] = bytes([0x0D, 0, 0, 0, 0]) + (page_size % 65536).to_bytes(2, "big") + b"\x00"
    path.write_bytes(bytes(data))
    damaged = Store(path)
    assert damaged.runs() == []  # silent at the query level...
    assert any("never used" in p for p in damaged.integrity())  # ...but integrity_check sees it
    r = TestClient(create_app(damaged), base_url=LOCAL).get("/healthz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable", "reason": "integrity"}
