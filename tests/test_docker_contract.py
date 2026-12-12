"""Container-facing application contracts, independent of Docker availability."""

import sqlite3
from unittest.mock import patch
from fastapi.testclient import TestClient
from firasa.cli import main
from firasa.core import Store
from firasa.webapp import create_app


def test_health_ready_and_host_restriction(tmp_path):
    client = TestClient(create_app(Store(tmp_path / "db.sqlite3")), base_url="http://127.0.0.1:8765")
    response = client.get("/healthz", headers={"host": "127.0.0.1:8765"})
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert client.get("/healthz", headers={"host": "example.invalid"}).status_code == 403


def test_health_database_failure(tmp_path):
    store = Store(tmp_path / "db.sqlite3")
    client = TestClient(create_app(store), base_url="http://127.0.0.1:8765")
    with patch.object(store, "db", side_effect=sqlite3.OperationalError("unavailable")):
        response = client.get("/healthz")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


def test_native_cli_default_is_loopback(tmp_path):
    with patch("uvicorn.run") as run:
        assert main(["--db", str(tmp_path / "db.sqlite3"), "serve"]) == 0
        assert run.call_args.kwargs["host"] == "127.0.0.1"
        assert run.call_args.kwargs["proxy_headers"] is False


def test_explicit_container_bind(tmp_path):
    with patch("uvicorn.run") as run:
        assert main(["--db", str(tmp_path / "db.sqlite3"), "serve", "--host", "0.0.0.0"]) == 0
        assert run.call_args.kwargs["host"] == "0.0.0.0"
        assert run.call_args.kwargs["proxy_headers"] is False


def test_pre_rename_database_is_opened_not_replaced(tmp_path, capsys):
    from firasa.cli import resolve_db

    old = tmp_path / "cornsweet.sqlite3"
    Store(old).add_group({"ssid": "LEGACY", "complete": False, "operator": "test", "source": "test", "effective_at": 1})
    assert resolve_db(tmp_path / "firasa.sqlite3") == old
    assert "pre-rename" in capsys.readouterr().err
    assert main(["--db", str(tmp_path / "firasa.sqlite3"), "inventory"]) == 0
    assert "LEGACY" in capsys.readouterr().out and not (tmp_path / "firasa.sqlite3").exists()
    (tmp_path / "new").mkdir()
    assert resolve_db(tmp_path / "new" / "firasa.sqlite3") == tmp_path / "new" / "firasa.sqlite3"
