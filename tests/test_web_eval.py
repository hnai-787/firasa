import json
import re
from fastapi.testclient import TestClient
from firasa.webapp import create_app
from firasa.core import Store
from firasa.demo import seed, example, GROUP
from firasa.evaluation import metrics, evaluate


def test_web(tmp_path):
    st = Store(tmp_path / "test.sqlite3")
    seed(st)
    c = TestClient(create_app(st), base_url="http://127.0.0.1:8765")
    page = c.get("/")
    assert page.status_code == 200 and "FiRasa" in page.text
    token = re.search(r'name="firasa-token" content="([^"]+)"', page.text).group(1)
    hdr = {"x-firasa-token": token}
    assert c.get("/api/runs").status_code == 403
    assert c.get("/api/runs", headers=hdr).status_code == 200
    assert c.get("/api/runs/1/replay", headers=hdr).json()["match"]
    assert c.get("/api/runs/1/export/csv", headers=hdr).status_code == 200
    assert c.post("/api/groups", json=GROUP).status_code == 403
    assert c.post("/api/groups", json=GROUP, headers={**hdr, "origin": "https://not-local.test"}).status_code == 403
    assert c.get("/", headers={"host": "example.com"}).status_code == 403
    assert c.post("/api/import?name=x.json", content=json.dumps(example("C6")), headers=hdr).status_code == 200
    assert c.post("/api/import?name=x.pcap", content=b"bad", headers=hdr).status_code == 400


def test_abstain_counts():
    m = metrics(
        [
            {"label": "suspicious", "prediction": "inconclusive"},
            {"label": "suspicious", "prediction": "suspicious"},
            {"label": "benign", "prediction": "consistent", "authorized_ap_hours": 1},
        ]
    )
    assert m["recall"] == 0.5 and m["classification_coverage"] == 2 / 3


def test_evaluation(tmp_path):
    st = Store(tmp_path / "test.sqlite3")
    seed(st)
    sessions = []
    for i in range(7):
        c = f"C{i}"
        f = tmp_path / (c + ".json")
        f.write_text(json.dumps(example(c)))
        sessions.append(
            {
                "id": c,
                "file": f.name,
                "partition": "test",
                "label": "suspicious" if i in (2, 3, 4, 5) else "benign",
                "authorized_ap_hours": 1,
            }
        )
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"sessions": sessions}))
    r = evaluate(m, st)
    assert r["provenance"] == "synthetic"
    assert r["methods"]["firasa"]["metrics"]["recall"] == 0.75
