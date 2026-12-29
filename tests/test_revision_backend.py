"""Regresiones de la revisión del backend (diciembre 2026).

Cada prueba cubre un error encontrado y corregido. Cuentas ficticias y bases
temporales (tmp_path); con IDATA_SENTINEL_TEST_PG=1 corren contra el PostgreSQL
temporal de conftest. Ninguna toca la base real ni la red.
"""
from __future__ import annotations

import os
import re
import time

import pytest
from fastapi.testclient import TestClient

import idata_sentinel.interfaces.webapp as webapp
from idata_sentinel.interfaces.webapp import create_app
from idata_sentinel.storage.accounts import AccountError, AccountStore, accounts_path_for, user_store_path
from idata_sentinel.storage.db import ScanStore
from idata_sentinel.storage.domain_verification import DomainVerifications
from idata_sentinel.storage.retention import apply_retention
from tests.auth_helpers import TEST_PASSWORD, csrf_of, login, make_user

PG = os.environ.get("IDATA_SENTINEL_TEST_PG") == "1"
HTML = {"Accept": "text/html,application/xhtml+xml"}


@pytest.fixture
def store(tmp_path) -> ScanStore:
    path = tmp_path / "principal.db"
    if PG:
        accounts = AccountStore(accounts_path_for(path))
        return ScanStore(path, owner=lambda: getattr(accounts.main_store_owner(), "id", None))
    return ScanStore(path)


@pytest.fixture
def app(store):
    return create_app(store=store)


@pytest.fixture
def ana(app):
    return make_user(app, "ana@prueba.test", admin=True, main_store=True)


@pytest.fixture
def beto(app):
    return make_user(app, "beto@prueba.test")


@pytest.fixture(autouse=True)
def _no_real_scans(monkeypatch):
    calls = []

    async def fake_run_job(store, job, *, authorization, record):
        calls.append(job)

    monkeypatch.setattr(webapp, "_run_job", fake_run_job)
    return calls


def _client(app, user=None, **kwargs) -> TestClient:
    client = TestClient(app, follow_redirects=False, **kwargs)
    return login(client, user) if user else client


# -- Sesión vencida en un formulario: 303, no 307 ---------------------------------

def test_post_without_session_redirects_with_303_and_does_not_replay_the_form(app, ana):
    r = _client(app).post("/escanear", data={"target": "https://x.test", "csrf_token": "x"})
    assert r.status_code == 303 and r.headers["location"] == "/ingresar?aviso=vencida"
    page = _client(app).get("/ingresar?aviso=vencida")
    assert "Tu sesión terminó" in page.text


def test_get_without_session_still_keeps_the_return_path(app, ana):
    r = _client(app).get("/objetivo/historial?target=x")
    assert r.status_code == 307
    assert r.headers["location"].startswith("/ingresar?siguiente=%2Fobjetivo%2Fhistorial")


# -- Errores HTTP legibles en el navegador ----------------------------------------

def test_browser_gets_an_html_error_page_and_api_keeps_json(app, ana):
    client = _client(app, ana)
    page = client.get("/objetivo", params={"target": "https://no-existe.test"}, headers=HTML)
    assert page.status_code == 404 and page.headers["content-type"].startswith("text/html")
    assert "Objetivo sin escaneos registrados" in page.text and "Volver al inicio" in page.text
    unknown = client.get("/ruta-que-no-existe", headers=HTML)
    assert unknown.status_code == 404 and "Página no encontrada" in unknown.text
    api = client.get("/api/objetivo", params={"target": "https://no-existe.test"}, headers=HTML)
    assert api.status_code == 404 and api.json() == {"detail": "Objetivo sin escaneos registrados"}
    # Quien pide solo JSON lo sigue recibiendo.
    assert client.get("/ruta-que-no-existe", headers={"Accept": "application/json"}).json() == {"detail": "Not Found"}


@pytest.mark.parametrize("method,path,data", [
    ("get", "/no-existe", None), ("get", "/objetivo", None), ("get", "/salir", None),
    ("get", "/admin/creditos?usuario=0", None), ("post", "/escanear", {"target": ""}),
])
def test_common_errors_show_a_friendly_page_with_the_same_status(app, ana, method, path, data):
    client = _client(app, ana)
    if data is not None:
        data = dict(data, csrf_token=csrf_of(client, "/nuevo"))
    r = getattr(client, method)(path, **({"data": data} if data is not None else {}))
    assert r.status_code in (404, 405, 422) and r.headers["content-type"].startswith("text/html")
    assert "Volver al inicio" in r.text and '"detail"' not in r.text


def test_html_error_page_escapes_the_message_and_keeps_security_headers(app, ana):
    r = _client(app, ana).get("/objetivo", params={"target": "<script>alert(1)</script>"}, headers=HTML)
    assert r.status_code == 404 and "<script>" not in r.text
    assert "content-security-policy" in r.headers and r.headers["cache-control"] == "no-store"


def test_redirect_from_auth_is_preserved_for_browsers(app, ana):
    r = _client(app).get("/nuevo", headers=HTML)
    assert r.status_code == 307 and r.headers["location"] == "/ingresar?siguiente=%2Fnuevo"


def test_non_admin_gets_404_page_for_admin_routes(app, ana, beto):
    r = _client(app, beto).get("/admin/creditos", headers=HTML)
    assert r.status_code == 404 and "beto@prueba.test" not in r.text


# -- Enlaces de restablecimiento: un solo uso de verdad -----------------------------

def test_weak_password_does_not_burn_the_reset_link(app, beto):
    accounts = app.state.accounts
    token = accounts.create_reset_token(beto.id)
    with pytest.raises(AccountError):
        accounts.consume_reset_token(token, "corta")
    assert accounts.reset_token_user(token) is not None          # sigue vigente
    accounts.consume_reset_token(token, "frase-nueva-de-beto-2026")
    assert accounts.authenticate("beto@prueba.test", "frase-nueva-de-beto-2026")[0] is not None


def test_reset_link_cannot_be_used_twice(app, beto):
    accounts = app.state.accounts
    token = accounts.create_reset_token(beto.id)
    accounts.consume_reset_token(token, "frase-nueva-de-beto-2026")
    with pytest.raises(AccountError):
        accounts.consume_reset_token(token, "otra-frase-distinta-2026")
    assert accounts.authenticate("beto@prueba.test", "frase-nueva-de-beto-2026")[0] is not None


def test_changing_the_password_invalidates_pending_reset_links(app, beto):
    accounts = app.state.accounts
    token = accounts.create_reset_token(beto.id)
    accounts.set_password(beto.id, "frase-elegida-por-beto-2026")
    assert accounts.reset_token_user(token) is None
    with pytest.raises(AccountError):
        accounts.consume_reset_token(token, "frase-del-enlace-viejo-26")


# -- Bloqueo por intentos fallidos ---------------------------------------------------

def test_failed_logins_lock_the_account_after_five_attempts(app, beto):
    accounts = app.state.accounts
    for _ in range(5):
        assert accounts.authenticate("beto@prueba.test", "clave-equivocada-123")[1] == "clave-incorrecta"
    assert accounts.authenticate("beto@prueba.test", TEST_PASSWORD) == (None, "cuenta-bloqueada")
    with accounts._connect() as conn:
        row = conn.execute("SELECT failed_logins, locked_until FROM users WHERE id = ?", (beto.id,)).fetchone()
    assert row[0] == 5 and row[1] > time.time()


# -- Configuración inicial detrás de un proxy local ------------------------------------

@pytest.mark.parametrize("header", ["X-Forwarded-For", "Forwarded", "X-Real-IP"])
def test_first_run_behind_a_local_proxy_requires_the_setup_key(store, header):
    app = create_app(store=store)
    local = TestClient(app, follow_redirects=False, client=("127.0.0.1", 50000))
    assert 'name="setup_key"' not in local.get("/configuracion-inicial").text
    proxied = local.get("/configuracion-inicial", headers={header: "203.0.113.7"}).text
    assert 'name="setup_key"' in proxied


# -- Alcance de la auditoría: una sola consulta y mismo resultado ---------------------

def test_unverified_hosts_are_computed_from_one_listing(app, beto, monkeypatch):
    domains = app.state.domains
    v = domains.request(beto.id, "ejemplo.cl")
    domains.record_check(beto.id, v["id"], ok=True, method="dns", message="ok")
    calls = []
    original = DomainVerifications.list
    monkeypatch.setattr(DomainVerifications, "list", lambda self, uid: calls.append(uid) or original(self, uid))
    hosts = ["www.ejemplo.cl", "ejemplo.cl", "otro.cl", "OTRO.cl."] + [f"h{i}.ajeno.cl" for i in range(200)]
    missing = domains.unverified(beto.id, hosts)
    assert len(calls) == 1
    assert "www.ejemplo.cl" not in missing and "ejemplo.cl" not in missing
    assert missing[0] == "otro.cl" and missing.count("otro.cl") == 1 and len(missing) == 201
    assert domains.is_verified(beto.id, "api.ejemplo.cl") and not domains.is_verified(beto.id, "otro.cl")


# -- Auditoría: siempre exige dominio verificado, aunque las restricciones estén apagadas --

def test_audit_requires_a_verified_domain_even_with_restrictions_off(app, ana, beto, _no_real_scans):
    credits = app.state.credits
    credits.set_switch("tier_restrictions_enforced", False)
    assert not credits.restrictions_enforced()
    client = _client(app, beto)
    token = csrf_of(client, "/nuevo")
    form = {"csrf_token": token, "target": "https://sitio-beto.cl", "mode": "audit",
            "authorized_by": "Beto", "contract": "OC-1", "i_have_authorization": "1"}
    r = client.post("/escanear", data=form)
    assert r.status_code == 400 and "verificar la propiedad" in r.text
    assert not _no_real_scans
    # Con el dominio verificado por la misma cuenta, sí se lanza.
    v = app.state.domains.request(beto.id, "sitio-beto.cl")
    app.state.domains.record_check(beto.id, v["id"], ok=True, method="dns", message="ok")
    assert client.post("/escanear", data=form).status_code == 303
    # La administración sigue exenta.
    admin = _client(app, ana)
    form_admin = dict(form, csrf_token=csrf_of(admin, "/nuevo"), target="https://otro-sitio.cl")
    assert admin.post("/escanear", data=form_admin).status_code == 303


# -- Cambio de rol: al quitar la administración se recupera el nivel anterior ----------

def test_demoting_an_admin_restores_its_previous_premium_tier(app, ana, beto):
    credits = app.state.credits
    premium = credits.plan_by_code("premium")["id"]
    credits.set_user_plan(beto.id, premium, actor_id=ana.id, reason="Prueba")
    client = _client(app, ana)
    token = csrf_of(client, "/admin/usuarios")
    assert client.post(f"/admin/usuarios/{beto.id}/rol", data={"csrf_token": token, "rol": "admin"}).status_code == 303
    assert client.post(f"/admin/usuarios/{beto.id}/rol", data={"csrf_token": token, "rol": "user"}).status_code == 303
    assert app.state.accounts.get_user(beto.id).role == "user"
    assert credits.summary(beto.id)["plan_id"] == premium


# -- Retención acotada a la cuenta (tablas comunes en PostgreSQL) ---------------------

def test_retention_never_deletes_another_accounts_scans(app, store, ana, beto):
    beto_store = ScanStore(user_store_path(store.path, beto.db_file), owner=beto.id if PG else None)
    old = "2020-01-01T00:00:00+00:00"
    for s in (store, beto_store):
        s.record_scan(target="https://viejo.test", mode="passive", score=50, grade="F", findings=[], scanned_at=old)
        s.record_scan(target="https://viejo.test", mode="passive", score=55, grade="F", findings=[], scanned_at=old)
    result = apply_retention(store, days=30)
    assert result.deleted == 1 and result.kept_baselines == 1
    assert len(store.versions("https://viejo.test")) == 1
    assert len(beto_store.versions("https://viejo.test")) == 2          # la otra cuenta no se tocó


# -- Un análisis que no llega a lanzarse devuelve su reserva -------------------------

def test_scan_that_fails_before_starting_releases_credits_and_queue_slot(app, ana, beto, monkeypatch):
    credits = app.state.credits
    credits.set_switch("credits_enforced", True)
    before = credits.balance(beto.id)
    client = _client(app, beto, raise_server_exceptions=False)
    token = csrf_of(client, "/nuevo")

    def broken(*args, **kwargs):
        raise RuntimeError("base de datos no disponible")
    monkeypatch.setattr(app.state.accounts, "record_attempt", broken)
    r = client.post("/escanear", data={"target": "https://sitio-de-beto.test", "mode": "passive",
                                       "csrf_token": token, "record": "1"})
    assert r.status_code == 500
    assert not any(j.owner_id == beto.id for j in app.state.jobs.values())
    assert credits.balance(beto.id) == before
    assert credits.summary(beto.id)["reserved"] == 0 and credits.verify(beto.id)


# -- Correo a la administración: el enlace no sale de la cabecera Host ------------------

@pytest.mark.parametrize("public_url", ["", "https://sentinel.ejemplo.cl/"])
def test_new_account_email_link_ignores_the_host_header(app, ana, monkeypatch, public_url):
    sent = []
    monkeypatch.setenv("IDATA_SMTP_HOST", "smtp.ejemplo.test")
    monkeypatch.setenv("IDATA_SMTP_FROM", "avisos@ejemplo.test")
    monkeypatch.setenv(webapp.PUBLIC_URL_ENV, public_url)
    monkeypatch.setattr(webapp.EmailNotifier, "_smtp_send", lambda self, msg: sent.append(msg))
    client = TestClient(app, follow_redirects=False)
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/registro").text).group(1)
    r = client.post("/registro", headers={"Host": "sitio-falso.example"},
                    data={"email": "nueva@prueba.test", "name": "Nueva", "password": "frase-larga-de-prueba",
                          "password2": "frase-larga-de-prueba", "acepto": "1", "csrf_token": token})
    assert r.status_code == 303 and len(sent) == 1
    body = sent[0].get_content()
    assert "sitio-falso.example" not in body and "/admin/usuarios" in body
    if public_url:
        assert "https://sentinel.ejemplo.cl/admin/usuarios" in body


def test_failed_webhook_log_does_not_contain_the_secret_path(caplog):
    import asyncio

    from idata_sentinel.modules.monitoring.alerts import Alert, WebhookNotifier

    class Broken:
        async def post(self, *a, **k):
            raise RuntimeError("caído")

    notifier = WebhookNotifier(url="https://hooks.ejemplo.test/services/T000/B000/secreto-del-webhook", http=Broken())
    assert asyncio.run(notifier.send(Alert(level="info", title="t", summary="s", target="https://x.test"))) is False
    assert "secreto-del-webhook" not in caplog.text and "hooks.ejemplo.test" in caplog.text


# -- Pedidos del rastreo de QA -----------------------------------------------------------

@pytest.mark.parametrize("target", ["http://127.1/", "http://0177.0.0.1/", "http://0x7f.0.0.1/", "http://10.1/",
                                    "http://0xa9.254.169.254/", "http://192.168.0x1.1/", "http://0300.0250.1.1/"])
def test_shorthand_octal_and_hex_ipv4_are_rejected_before_reserving_credits(target):
    assert "privadas" in (webapp._target_problem(target) or "")


@pytest.mark.parametrize("target", ["https://ejemplo.cl/", "https://abc.de/", "https://0x.cafe.example.cl/",
                                    "https://8.8.8.8/", "https://123.example.com/"])
def test_normal_names_and_public_ips_are_still_accepted(target):
    assert webapp._target_problem(target) is None


def test_non_canonical_public_ip_asks_for_the_usual_form():
    assert "forma habitual" in webapp._target_problem("http://8.8.2056/")


def test_compare_rejects_shorthand_private_ip_without_reserving(app, ana, _no_real_scans):
    client = _client(app, ana)
    r = client.post("/comparar", data={"csrf_token": csrf_of(client, "/comparar"), "nueva_url": ["http://127.1/",
                                       "https://otro.test"], "autorizacion": "1"})
    assert r.status_code == 400 and "privadas" in r.text and not _no_real_scans


def test_expired_session_cookie_gets_notice_and_is_cleared(app, ana):
    client = _client(app)
    client.cookies.set(webapp.SESSION_COOKIE, "token-vencido-o-inexistente")
    r = client.get("/nuevo")
    assert r.status_code == 307 and r.headers["location"] == "/ingresar?aviso=vencida&siguiente=%2Fnuevo"
    assert webapp.SESSION_COOKIE in r.headers.get("set-cookie", "") and "Max-Age=0" in r.headers["set-cookie"]
    home = client.get("/")
    assert home.status_code == 200 and "Max-Age=0" in home.headers.get("set-cookie", "")


def test_logged_in_users_skip_login_and_registration_forms(app, ana):
    client = _client(app, ana)
    r = client.get("/ingresar?siguiente=/prioridades")
    assert r.status_code == 303 and r.headers["location"] == "/prioridades"
    assert client.get("/ingresar?siguiente=https://otro.example").headers["location"] == "/"
    assert client.get("/registro").headers["location"] == "/"
    assert _client(app).get("/ingresar").status_code == 200     # sin sesión: el formulario


def test_duplicate_modules_run_once():
    assert webapp._resolve_modules("vuln,vuln_identification,assets,vuln") == ["vuln_identification", "asset_inventory"]


def test_json_export_downloads_only_with_the_parameter(app, store, ana):
    store.record_scan(target="https://www.sitio.test/ruta", mode="passive", score=80, grade="B", findings=[])
    client = _client(app, ana)
    plain = client.get("/api/objetivo", params={"target": "https://www.sitio.test/ruta"})
    assert plain.status_code == 200 and "content-disposition" not in plain.headers
    dl = client.get("/api/objetivo", params={"target": "https://www.sitio.test/ruta", "descargar": "1"})
    assert dl.headers["content-disposition"] == 'attachment; filename="datos-www.sitio.test.json"'
    page = client.get("/objetivo", params={"target": "https://www.sitio.test/ruta"}).text
    assert "descargar=1" in page


def test_serve_trusts_forwarded_headers_only_when_declared(tmp_path, monkeypatch):
    import uvicorn
    from typer.testing import CliRunner

    from idata_sentinel.interfaces.cli import app as cli_app

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))
    monkeypatch.setattr(webapp, "create_app", lambda **kw: object())
    runner = CliRunner()
    monkeypatch.delenv("IDATA_SENTINEL_PROXY_CONFIABLE", raising=False)
    assert runner.invoke(cli_app, ["serve", "--db", str(tmp_path / "s.db")]).exit_code == 0
    assert "forwarded_allow_ips" not in calls[-1]
    monkeypatch.setenv("IDATA_SENTINEL_PROXY_CONFIABLE", "10.0.0.0/8")
    assert runner.invoke(cli_app, ["serve", "--db", str(tmp_path / "s.db")]).exit_code == 0
    assert calls[-1]["forwarded_allow_ips"] == "10.0.0.0/8" and calls[-1]["proxy_headers"] is True


def test_csrf_token_regex_helper_still_matches_forms(app, beto):
    # Salvaguarda para las pruebas anteriores: el formulario sigue llevando el token CSRF.
    page = _client(app, beto).get("/nuevo").text
    assert re.search(r'name="csrf_token" value="[^"]+"', page)
