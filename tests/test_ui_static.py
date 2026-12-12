"""Static guards for the UI (page, stylesheet, script) and the Compose resource limits."""
import re
import pytest
from importlib.resources import files
from pathlib import Path

PAGE = files('firasa').joinpath('ui.html').read_text(encoding='utf-8')
CSS = files('firasa').joinpath('static', 'app.css').read_text(encoding='utf-8')
JS = files('firasa').joinpath('static', 'app.js').read_text(encoding='utf-8')
UI = '\n'.join((PAGE, CSS, JS))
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
    assert '<title>FiRasa · Evil-twin scanner</title>' in UI and 'Spot the copy.' in UI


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


def test_review_regressions_stay_fixed():
    """Bugs found by the stakeholder UI reviews (2026-12-12)."""
    html = UI
    assert 'effective_at:Date.now()}' not in html, 'prefill must pass seconds, not milliseconds'
    assert 'td.diff' not in html and "'lens-diff'" in html, 'twin table must not reuse the findings .diff grid class'
    assert '.app{grid-template-columns:minmax(0,1fr)}' in html, 'mobile grid track must be allowed to shrink'
    assert "'/'+encodeURIComponent(arg)" in html, 'deep-link arguments must be encoded'


def test_no_inline_script_or_style_and_strict_csp():
    assert '<script>' not in PAGE and '<style>' not in PAGE and ' style="' not in PAGE
    assert not re.search(r'\son[a-z]+=', PAGE), 'inline event handlers would be blocked by the CSP'
    assert "setAttribute(k,v===true?'':v)" in JS and "el.style.cssText=v" in JS, 'style values go through the CSSOM, which the CSP allows'
    from fastapi.testclient import TestClient
    from firasa.core import Store
    from firasa.webapp import create_app
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        c = TestClient(create_app(Store(Path(d) / 'db.sqlite3')), base_url='http://127.0.0.1:8765')
        csp = c.get('/').headers['content-security-policy']
        assert "script-src 'self';" in csp and "style-src 'self';" in csp and 'unsafe' not in csp
        for name, kind in (('app.js', 'text/javascript'), ('app.css', 'text/css')):
            r = c.get('/static/' + name)
            assert r.status_code == 200 and r.headers['content-type'].startswith(kind)
        assert c.get('/static/../webapp.py').status_code == 404 and c.get('/static/ui.html').status_code == 404


def test_one_verdict_vocabulary_and_guidance():
    """Marketing/Product review: one set of words for levels, and advice for every sign the engine emits."""
    assert "word:'Suspicious'" in JS and "word:'Inconclusive'" in JS and "word:'No signs found'" in JS
    assert 'evil-twin signs' not in PAGE.lower() and 'Strong evil-twin signs' not in JS
    from firasa import twins
    import inspect
    emitted = set(re.findall(r'"([A-Z_]{6,})"', inspect.getsource(twins.analyse)))
    guided = set(re.findall(r'^  ([A-Z_]+):', JS, re.M))
    emitted -= {'LATIN', 'CYRILLIC', 'GREEK'}
    assert emitted <= guided, emitted - guided
    assert 'No sign is not proof of safety.' in PAGE and 'Scan length' in PAGE
    assert "confirm(`${a.bssid} is flagged" in JS, 'approving a flagged access point asks first'
