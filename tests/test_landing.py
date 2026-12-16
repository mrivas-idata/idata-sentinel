"""Página pública de presentación (/sentinel)."""

import re

from fastapi.testclient import TestClient

from idata_sentinel.interfaces.webapp import create_app
from idata_sentinel.storage.db import ScanStore
from tests.auth_helpers import make_user


def _app(tmp_path):
    return create_app(store=ScanStore(tmp_path / "s.db"))


def test_landing_is_public_and_links_to_real_login(tmp_path):
    client = TestClient(_app(tmp_path))
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    for anchor in ("inicio", "que-es", "caracteristicas", "como-funciona", "beneficios", "contacto"):
        assert f'id="{anchor}"' in html
        assert f'href="#{anchor}"' in html
    assert 'href="/ingresar"' in html
    assert "Ley 21.459" in html
    # Todos los enlaces internos de ancla apuntan a secciones que existen.
    ids = set(re.findall(r'id="([^"]+)"', html))
    for ref in re.findall(r'href="#([^"]+)"', html):
        assert ref in ids, ref
    # Los recursos estáticos existen.
    for src in re.findall(r'(?:href|src)="(/static/[^"?]+)', html):
        assert client.get(src).status_code == 200, src


def test_landing_shows_no_account_data(tmp_path):
    app = _app(tmp_path)
    make_user(app, "ana@prueba.test", admin=True)
    r = TestClient(app).get("/")
    assert "ana@prueba.test" not in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_landing_hides_register_link_when_registration_closed(tmp_path):
    app = create_app(store=ScanStore(tmp_path / "s.db"), registration="cerrado")
    html = TestClient(app).get("/").text
    assert 'href="/registro"' not in html


def test_login_page_links_to_landing(tmp_path):
    app = _app(tmp_path)
    make_user(app, "ana@prueba.test", admin=True)
    assert 'href="/">Conocer' in TestClient(app).get("/ingresar").text


def test_root_shows_dashboard_when_logged_in_and_alias_redirects(tmp_path):
    from tests.auth_helpers import login
    app = _app(tmp_path)
    ana = make_user(app, "ana@prueba.test", admin=True, main_store=True)
    client = login(TestClient(app), ana)
    page = client.get("/").text
    assert 'id="como-funciona"' not in page          # con sesión se ve el panel, no la portada
    assert 'id="como-funciona"' in client.get("/sentinel").text   # la presentación sigue disponible