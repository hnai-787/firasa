"""Static guards for the single-file UI and the Compose resource limits."""
import re
import pytest
from importlib.resources import files
from pathlib import Path

UI = files('firasa').joinpath('ui.html').read_text(encoding='utf-8')
COMPOSE_PATH = Path(__file__).resolve().parent.parent / 'compose.yaml'


def test_ui_never_parses_data_as_html():
    # SSIDs and other fields are attacker-controlled; the UI must only use textContent/DOM nodes.
    for sink in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function'):
        assert sink not in UI, sink


def test_ui_loads_nothing_remote():
    # The CSP forbids remote resources and the tool is offline-first.
    assert not re.search(r'''(?:src|href)\s*=\s*["']?(?:https?:)?//''', UI)
    assert '@import' not in UI
    # Only same-document fragment references (SVG gradients) are allowed in url().
    assert not re.search(r'''url\(\s*["']?(?!#)''', UI)


def test_ui_keeps_token_placeholder_and_title():
    assert UI.count('__LOCAL_TOKEN__') == 1
    assert '<title>FiRasa · Wireless identity</title>' in UI


@pytest.mark.skipif(not COMPOSE_PATH.exists(), reason='compose.yaml is not copied into the test image')
def test_compose_sets_memory_and_pid_limits():
    COMPOSE = COMPOSE_PATH.read_text(encoding='utf-8')
    assert re.search(r'^\s+mem_limit:\s*512m\s*$', COMPOSE, re.M)
    assert re.search(r'^\s+memswap_limit:\s*512m\s*$', COMPOSE, re.M)
    assert re.search(r'^\s+pids_limit:\s*128\s*$', COMPOSE, re.M)


def test_favicon_is_same_origin_svg():
    from fastapi.testclient import TestClient
    from firasa.core import Store
    from firasa.webapp import create_app
    import tempfile
    assert '<link rel="icon" type="image/svg+xml" href="/favicon.svg">' in UI
    with tempfile.TemporaryDirectory() as d:
        c = TestClient(create_app(Store(Path(d) / 'db.sqlite3')), base_url='http://127.0.0.1:8765')
        r = c.get('/favicon.svg')
        assert r.status_code == 200 and r.headers['content-type'].startswith('image/svg+xml')
        assert b'<script' not in r.content and b'href' not in r.content
        csp = r.headers['content-security-policy']
        assert "img-src 'self';" in csp and "default-src 'none'" in csp and 'data:' not in csp
