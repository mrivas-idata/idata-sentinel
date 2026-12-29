"""Pruebas de seguridad de la plataforma web: aislamiento entre cuentas,
autenticación, sesiones, roles, CSRF, SSRF, cabeceras, errores y límites.

Todo con cuentas ficticias y bases temporales (tmp_path). Ninguna prueba toca
la base real ni se conecta a sitios externos.
"""
from __future__ import annotations

import asyncio
import os
import re
import socket
import sqlite3
import time
import warnings

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from fastapi.testclient import TestClient  # noqa: E402

import idata_sentinel.interfaces.webapp as webapp  # noqa: E402
from idata_sentinel.core import net_guard  # noqa: E402
from idata_sentinel.core.http_client import MAX_BODY_BYTES, FetchError, HttpClient  # noqa: E402
from idata_sentinel.interfaces.webapp import (  # noqa: E402
    PRE_CSRF_COOKIE, SESSION_COOKIE, ScanJob, _target_problem, create_app,
)
from idata_sentinel.storage.accounts import (  # noqa: E402
    AccountError, AccountStore, accounts_path_for, hash_password, user_store_path, verify_password,
)
from idata_sentinel.storage.db import ScanStore  # noqa: E402
from tests.auth_helpers import TEST_PASSWORD, csrf_of, login, make_user  # noqa: E402

#: Con IDATA_SENTINEL_TEST_PG=1 las mismas pruebas corren contra PostgreSQL temporal (ver conftest).
PG = os.environ.get("IDATA_SENTINEL_TEST_PG") == "1"
sqlite_only = pytest.mark.skipif(PG, reason="comprueba archivos SQLite; en PostgreSQL no existen")

A_SITE = "https://sitio-de-ana.test"
A_SITE_2 = "https://segundo-de-ana.test"
B_SITE = "https://sitio-de-beto.test"


def _finding(fid="hsts_missing", severity="high"):
    return {"id": fid, "module": "vuln_identification", "category": "Cabeceras", "severity": severity,
            "likelihood": "high", "status": "fail", "title": f"Título {fid}", "finding": "f",
            "business_impact": "i", "recommendation": "r", "evidence": "dato-privado-de-ana", "references": []}


@pytest.fixture
def store(tmp_path) -> ScanStore:
    path = tmp_path / "principal.db"
    if PG:  # mismo almacén que usa la app: el de la cuenta dueña de la base principal
        accounts = AccountStore(accounts_path_for(path))
        return ScanStore(path, owner=lambda: getattr(accounts.main_store_owner(), "id", None))
    return ScanStore(path)


def _store_of(store, user) -> ScanStore:
    """Almacén de otra cuenta (archivo propio en SQLite; filtro por cuenta en PostgreSQL)."""
    return ScanStore(user_store_path(store.path, user.db_file), owner=user.id if PG else None)


def _db_bytes(app) -> bytes:
    """Contenido guardado de cuentas, sesiones y enlaces (para comprobar que no hay secretos en claro)."""
    if not PG:
        return app.state.accounts.path.read_bytes()
    with app.state.accounts._connect() as conn:
        rows = [repr(tuple(r)) for t in ("users", "sessions", "reset_tokens") for r in conn.execute(f"SELECT * FROM {t}")]
    return "\n".join(rows).encode()


@pytest.fixture
def app(store):
    return create_app(store=store)


@pytest.fixture
def ana(app, store):
    """Cuenta administradora dueña de la base principal, con dos sitios analizados."""
    user = make_user(app, "ana@prueba.test", admin=True, main_store=True)
    store.record_scan(target=A_SITE, mode="passive", score=60, grade="D", findings=[_finding()])
    store.record_scan(target=A_SITE, mode="passive", score=70, grade="C", findings=[_finding()])
    store.record_scan(target=A_SITE_2, mode="passive", score=80, grade="B", findings=[_finding("csp_missing")])
    return user


@pytest.fixture
def beto(app):
    return make_user(app, "beto@prueba.test")


def _client(app, user=None, follow=False) -> TestClient:
    client = TestClient(app, follow_redirects=follow)
    return login(client, user) if user else client


def _pre_csrf(client, path="/ingresar") -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text).group(1)


def _real_login(client, email, password, siguiente=""):
    token = _pre_csrf(client)
    return client.post("/ingresar", data={"email": email, "password": password, "csrf_token": token,
                                          "siguiente": siguiente})


@pytest.fixture(autouse=True)
def _no_real_scans(monkeypatch):
    """Ningún test lanza un análisis real: se registra la llamada y nada más."""
    calls = []

    async def fake_run_job(store, job, *, authorization, record):
        calls.append((store, job))

    monkeypatch.setattr(webapp, "_run_job", fake_run_job)
    return calls


# ---------------------------------------------------------------------------
# 1. Aislamiento entre cuentas (IDOR / BOLA)
# ---------------------------------------------------------------------------

def test_other_account_does_not_see_targets_in_dashboard_or_menu(app, ana, beto):
    page = _client(app, beto).get("/").text
    assert "sitio-de-ana" not in page and "segundo-de-ana" not in page
    assert "sitio-de-ana" in _client(app, ana).get("/").text


@pytest.mark.parametrize("path", [
    "/objetivo", "/objetivo/informe", "/objetivo/informe.pdf", "/objetivo/historial",
    "/objetivo/versiones", "/objetivo/eliminar", "/api/objetivo", "/api/prioridades/vista-previa",
])
def test_every_target_route_returns_404_for_another_accounts_target(app, ana, beto, path):
    client = _client(app, beto)
    response = client.get(path, params={"target": A_SITE})
    assert response.status_code == 404, path
    assert "dato-privado-de-ana" not in response.text


def test_version_id_manipulation_cannot_reach_another_accounts_scan(app, store, ana, beto):
    client = _client(app, beto)
    # Beto tiene su propio análisis n.º 1 en SU base; los ids de Ana no existen para él.
    client.app.state.accounts  # noqa: B018
    beto_store = _store_of(store, beto)
    own_scan = beto_store.record_scan(target=B_SITE, mode="passive", score=90, grade="A", findings=[])
    for version in (1, 2, 3, 999):
        r = client.get("/objetivo", params={"target": A_SITE, "version": version})
        assert r.status_code == 404
        assert "dato-privado-de-ana" not in r.text
    assert client.get("/objetivo/versiones", params={"target": A_SITE, "v": [1, 2]}).status_code == 404
    # Y con su propio sitio, la versión es la suya, no la de Ana (en SQLite es el id 1;
    # en PostgreSQL los ids son comunes a todas las cuentas).
    own = client.get("/objetivo", params={"target": B_SITE, "version": own_scan.id})
    assert own.status_code == 200 and "dato-privado-de-ana" not in own.text


def test_compare_result_cannot_include_another_accounts_sites(app, ana, beto):
    client = _client(app, beto)
    r = client.get("/comparar/resultado", params={"objetivo": [A_SITE, A_SITE_2]})
    assert r.status_code == 404
    assert "segundo-de-ana" not in _client(app, beto).get("/comparar").text


def test_other_account_cannot_archive_or_restore_targets(app, store, ana, beto):
    client = _client(app, beto)
    token = csrf_of(client)
    r = client.post("/objetivo/eliminar", data={"target": A_SITE, "csrf_token": token})
    assert "aviso=no-encontrado" in r.headers["location"]
    assert not store.is_archived(A_SITE)
    store.archive_target(A_SITE_2)
    r = client.post("/objetivo/restaurar", data={"target": A_SITE_2, "csrf_token": token})
    assert "aviso=no-encontrado" in r.headers["location"]
    assert store.is_archived(A_SITE_2)


def test_priorities_are_per_account(app, store, ana, beto):
    client = _client(app, beto)
    r = client.post("/prioridades", data={"csrf_token": csrf_of(client), "p_cookies": "muy_alta"})
    assert r.status_code == 303
    assert store.get_priorities() is None                      # la base de Ana no cambió
    beto_store = _store_of(store, beto)
    assert beto_store.get_priorities()["priorities"]["cookies"] == "muy_alta"


def test_jobs_and_api_results_are_visible_only_to_their_owner(app, ana, beto):
    job = ScanJob(id="trabajo-de-ana", target=A_SITE, mode="passive", modules="all", rate_limit=2,
                  owner_id=ana.id, status="done", result={"secreto": "dato-privado-de-ana"})
    running = ScanJob(id="en-curso-de-ana", target=A_SITE, mode="passive", modules="all", rate_limit=2,
                      owner_id=ana.id)
    app.state.jobs[job.id] = job
    app.state.jobs[running.id] = running
    client = _client(app, beto)
    for path in ("/escaneo/trabajo-de-ana", "/api/escaneo/trabajo-de-ana", "/escaneo/en-curso-de-ana"):
        r = client.get(path)
        assert r.status_code == 404, path
        assert "dato-privado-de-ana" not in r.text
    page = client.get("/").text
    assert "en-curso-de-ana" not in page                       # indicador de actividad filtrado
    assert _client(app, ana).get("/api/escaneo/trabajo-de-ana").json()["result"]["secreto"]


def test_comparison_progress_is_visible_only_to_its_owner(app, ana, beto):
    app.state.comparisons["cmp-ana"] = {"targets": [A_SITE], "jobs": [], "owner_id": ana.id, "started_ts": time.time()}
    assert _client(app, beto).get("/comparar/progreso/cmp-ana").status_code == 404
    assert _client(app, ana).get("/comparar/progreso/cmp-ana").status_code == 200


def test_new_scan_is_saved_in_the_owners_store(app, store, ana, beto, _no_real_scans):
    client = _client(app, beto)
    r = client.post("/escanear", data={"target": "https://nuevo.test", "mode": "passive",
                                       "csrf_token": csrf_of(client), "record": "1"})
    assert r.status_code == 303
    used_store, job = _no_real_scans[-1]
    assert job.owner_id == beto.id
    if PG:
        assert used_store._uid() == beto.id and used_store is not app.state.main_store
    else:
        assert used_store.path == user_store_path(store.path, beto.db_file)
        assert used_store.path != store.path


def test_data_access_without_session_fails_closed(app):
    """El almacén por cuenta no existe fuera de una petición autenticada."""
    with pytest.raises(RuntimeError):
        app.state.store.active_targets()


@sqlite_only
def test_account_data_files_are_separate(app, store, ana, beto):
    path = user_store_path(store.path, beto.db_file)
    _client(app, beto).get("/")
    assert path.exists() and path != store.path
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


@pytest.mark.parametrize("bad", ["../principal.db", "u1.db/../../x.db", "..\\x.db", "C:\\x.db", "/etc/passwd",
                                 "u1.sqlite", "", None, "u1.db\x00"])
def test_account_store_path_rejects_traversal(tmp_path, bad):
    with pytest.raises(ValueError):
        user_store_path(tmp_path / "principal.db", bad)


# ---------------------------------------------------------------------------
# 2. Autenticación y sesiones
# ---------------------------------------------------------------------------

def test_every_data_route_requires_a_session(app, ana):
    anon = _client(app)
    # La portada sin sesión es la página pública de presentación, sin datos de cuentas.
    home = anon.get("/")
    assert home.status_code == 200 and 'id="como-funciona"' in home.text and "ana@prueba.test" not in home.text
    for path in ("/nuevo", "/objetivo?target=x", "/prioridades", "/comparar", "/ayuda", "/cuenta",
                 "/admin/usuarios", "/escaneo/x", "/objetivo/historial?target=x"):
        assert anon.get(path).status_code == 307, path
    for path in ("/api/objetivo?target=x", "/api/escaneo/x", "/api/modulos"):
        assert anon.get(path).status_code == 401, path
    for path in ("/escanear", "/prioridades", "/objetivo/eliminar", "/comparar", "/salir", "/cuenta/clave"):
        r = anon.post(path, data={"target": "x"})
        # 303 (no 307): el navegador no debe reenviar el formulario a /ingresar.
        assert r.status_code == 303 and r.headers["location"] == "/ingresar?aviso=vencida", path


def test_login_sets_hardened_cookie_and_stores_only_a_hash(app, ana):
    client = _client(app)
    r = _real_login(client, "ana@prueba.test", TEST_PASSWORD)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = next(h for h in r.headers.get_list("set-cookie") if h.startswith(SESSION_COOKIE + "="))
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()
    token = client.cookies.get(SESSION_COOKIE)
    raw = _db_bytes(app)
    assert token.encode() not in raw                            # solo el hash queda en la base
    assert TEST_PASSWORD.encode() not in raw
    assert client.get("/").status_code == 200


def test_login_errors_are_generic_and_do_not_reveal_accounts(app, ana):
    wrong_pw = _real_login(_client(app), "ana@prueba.test", "otra-clave-equivocada")
    unknown = _real_login(_client(app), "nadie@prueba.test", "otra-clave-equivocada")
    assert wrong_pw.status_code == unknown.status_code == 401
    msg = "Correo o contraseña incorrectos"
    assert msg in wrong_pw.text and msg in unknown.text


def test_login_requires_the_form_token(app, ana):
    client = _client(app)
    r = client.post("/ingresar", data={"email": "ana@prueba.test", "password": TEST_PASSWORD})
    assert r.status_code == 400 and SESSION_COOKIE not in client.cookies
    client.cookies.set(PRE_CSRF_COOKIE, "a")
    r = client.post("/ingresar", data={"email": "ana@prueba.test", "password": TEST_PASSWORD, "csrf_token": "b"})
    assert r.status_code == 400


def test_login_rejects_cross_site_origin(app, ana):
    client = _client(app)
    token = _pre_csrf(client)
    r = client.post("/ingresar", data={"email": "ana@prueba.test", "password": TEST_PASSWORD, "csrf_token": token},
                    headers={"Origin": "https://atacante.example"})
    assert r.status_code == 400


BROWSER_SAME_ORIGIN = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate"}


@pytest.mark.parametrize("headers", [
    BROWSER_SAME_ORIGIN,
    {"Origin": "null", "Sec-Fetch-Site": "same-origin"},       # navegador con política de referer estricta
])
def test_real_browser_headers_are_accepted_on_setup_and_login(store, headers):
    """Regresión: un navegador real envía Origin / Sec-Fetch-Site y el formulario debe funcionar."""
    app = create_app(store=store)
    key = app.state.accounts.ensure_setup_key()
    client = _client(app)
    token = _pre_csrf(client, "/configuracion-inicial")
    r = client.post("/configuracion-inicial", headers=headers, data={
        "setup_key": key, "email": "admin@prueba.test", "password": "frase-larga-de-admin",
        "password2": "frase-larga-de-admin", "csrf_token": token})
    assert r.status_code == 303, r.text[:300]
    login_client = _client(app)
    token = _pre_csrf(login_client)
    r = login_client.post("/ingresar", headers=headers, data={
        "email": "admin@prueba.test", "password": "frase-larga-de-admin", "csrf_token": token})
    assert r.status_code == 303
    assert "no-referrer" not in login_client.get("/ingresar").text


@pytest.mark.parametrize("headers", [
    {"Origin": "null"},                                         # null sin confirmación del navegador
    {"Origin": "null", "Sec-Fetch-Site": "cross-site"},
    {"Origin": "http://testserver", "Sec-Fetch-Site": "cross-site"},
])
def test_ambiguous_or_cross_site_origins_are_rejected(app, ana, headers):
    client = _client(app)
    token = _pre_csrf(client)
    r = client.post("/ingresar", headers=headers, data={"email": "ana@prueba.test", "password": TEST_PASSWORD,
                                                        "csrf_token": token})
    assert r.status_code == 400


@pytest.mark.parametrize("nxt", ["//atacante.example/", "https://atacante.example/", "/\\atacante.example",
                                 "javascript:alert(1)"])
def test_login_redirect_cannot_leave_the_site(app, ana, nxt):
    r = _real_login(_client(app), "ana@prueba.test", TEST_PASSWORD, siguiente=nxt)
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_login_redirect_keeps_local_destination(app, ana):
    r = _real_login(_client(app), "ana@prueba.test", TEST_PASSWORD, siguiente="/prioridades")
    assert r.headers["location"] == "/prioridades"


def test_session_token_is_rotated_on_login(app, ana):
    client = _client(app)
    client.cookies.set(SESSION_COOKIE, "token-fijado-por-un-atacante")
    r = _real_login(client, "ana@prueba.test", TEST_PASSWORD)
    issued = next(h for h in r.headers.get_list("set-cookie") if h.startswith(SESSION_COOKIE + "="))
    assert "token-fijado-por-un-atacante" not in issued
    assert app.state.accounts.get_session("token-fijado-por-un-atacante") is None


def test_logout_invalidates_the_session_on_the_server(app, ana):
    client = _client(app, ana)
    old = client.cookies.get(SESSION_COOKIE)
    r = client.post("/salir", data={"csrf_token": csrf_of(client)})
    assert r.headers["location"] == "/ingresar?aviso=salida"
    replay = _client(app)
    replay.cookies.set(SESSION_COOKIE, old)                     # reutilizar la cookie copiada
    assert replay.get("/nuevo").status_code == 307


def test_logout_requires_csrf(app, ana):
    client = _client(app, ana)
    assert "error-seguridad" in client.post("/salir", data={"csrf_token": "x"}).headers["location"]
    assert client.get("/").status_code == 200


def test_idle_and_absolute_session_expiry(app, ana):
    client = _client(app, ana)
    with app.state.accounts._connect() as conn:
        conn.execute("UPDATE sessions SET last_seen = ?", (time.time() - 3 * 3600,))
    assert client.get("/nuevo").status_code == 307
    client = _client(app, ana)
    with app.state.accounts._connect() as conn:
        conn.execute("UPDATE sessions SET created_at = ?, last_seen = ?", (time.time() - 13 * 3600, time.time()))
    assert client.get("/nuevo").status_code == 307


def test_password_change_requires_current_password_and_closes_other_sessions(app, ana):
    first, second = _client(app, ana), _client(app, ana)
    bad = first.post("/cuenta/clave", data={"csrf_token": csrf_of(first), "actual": "no-es-la-clave",
                                            "nueva": "otra-frase-nueva-larga", "nueva2": "otra-frase-nueva-larga"})
    assert bad.status_code == 400
    ok = first.post("/cuenta/clave", data={"csrf_token": csrf_of(first), "actual": TEST_PASSWORD,
                                           "nueva": "otra-frase-nueva-larga", "nueva2": "otra-frase-nueva-larga"})
    assert ok.status_code == 303
    assert second.get("/nuevo").status_code == 307                   # la otra sesión quedó cerrada
    assert first.get("/").status_code == 200                    # esta sigue con un token nuevo
    assert app.state.accounts.authenticate("ana@prueba.test", "otra-frase-nueva-larga")[0] is not None


def test_account_lockout_after_repeated_failures(app, ana):
    for _ in range(5):
        _real_login(_client(app), "ana@prueba.test", "clave-equivocada-123")
    locked = _real_login(_client(app), "ana@prueba.test", TEST_PASSWORD)
    assert locked.status_code == 401                            # ni la clave correcta entra mientras dure
    with app.state.accounts._connect() as conn:
        conn.execute("UPDATE users SET locked_until = 0")
    assert _real_login(_client(app), "ana@prueba.test", TEST_PASSWORD).status_code == 303


def test_login_rate_limit_per_ip(app, ana):
    for i in range(20):
        _real_login(_client(app), f"nadie{i}@prueba.test", "clave-equivocada-123")
    assert _real_login(_client(app), "ana@prueba.test", TEST_PASSWORD).status_code == 429


def test_disabled_account_loses_its_sessions(app, ana, beto):
    client = _client(app, beto)
    assert client.get("/").status_code == 200
    app.state.accounts.set_status(beto.id, "disabled")
    assert client.get("/nuevo").status_code == 307
    assert _real_login(_client(app), "beto@prueba.test", TEST_PASSWORD).status_code == 401


def test_passwords_are_hashed_with_salt():
    a, b = hash_password("misma-clave-larga-1"), hash_password("misma-clave-larga-1")
    assert a != b and a.startswith("scrypt$") and "misma-clave" not in a
    assert verify_password("misma-clave-larga-1", a) and not verify_password("otra", a)


@pytest.mark.parametrize("password", ["corta", "123456789012", "aaaaaaaaaaaaaaaa", "x" * 300])
def test_weak_passwords_are_rejected(tmp_path, password):
    accounts = AccountStore(tmp_path / "c.db")
    with pytest.raises(AccountError):
        accounts.create_user(email="x@prueba.test", password=password)


# ---------------------------------------------------------------------------
# 3. Registro, configuración inicial, restablecimiento y roles
# ---------------------------------------------------------------------------

def test_registration_requires_admin_approval_by_default(app, ana):
    client = _client(app)
    token = _pre_csrf(client, "/registro")
    r = client.post("/registro", data={"email": "nueva@prueba.test", "password": "frase-larga-de-prueba",
                                       "password2": "frase-larga-de-prueba", "acepto": "1", "csrf_token": token})
    assert r.status_code == 303 and "aviso=registro" in r.headers["location"]
    assert SESSION_COOKIE not in client.cookies
    pending = _real_login(_client(app), "nueva@prueba.test", "frase-larga-de-prueba")
    assert pending.status_code == 401 and "aún no ha sido activada" in pending.text
    new = app.state.accounts.get_user_by_email("nueva@prueba.test")
    admin = _client(app, ana)
    admin.post(f"/admin/usuarios/{new.id}/estado", data={"csrf_token": csrf_of(admin), "estado": "active"})
    assert _real_login(_client(app), "nueva@prueba.test", "frase-larga-de-prueba").status_code == 303


def test_duplicate_registration_gives_the_same_answer(app, ana, beto):
    client = _client(app)
    token = _pre_csrf(client, "/registro")
    r = client.post("/registro", data={"email": "beto@prueba.test", "password": "frase-larga-de-prueba",
                                       "password2": "frase-larga-de-prueba", "acepto": "1", "csrf_token": token})
    assert r.status_code == 303 and "aviso=registro" in r.headers["location"]
    assert app.state.accounts.authenticate("beto@prueba.test", TEST_PASSWORD)[0] is not None  # no se pisó


def test_registration_cannot_choose_role_or_storage(app, ana, store):
    client = _client(app)
    token = _pre_csrf(client, "/registro")
    client.post("/registro", data={"email": "intruso@prueba.test", "password": "frase-larga-de-prueba",
                                   "password2": "frase-larga-de-prueba", "acepto": "1", "csrf_token": token,
                                   "role": "admin", "status": "active", "db_file": "__principal__"})
    user = app.state.accounts.get_user_by_email("intruso@prueba.test")
    assert user.role == "user" and user.status == "pending" and user.db_file == f"u{user.id}.db"


def test_closed_registration(store):
    app = create_app(store=store, registration="cerrado")
    make_user(app, "ana@prueba.test", admin=True, main_store=True)
    assert _client(app).get("/registro").headers["location"] == "/ingresar"


@sqlite_only  # datos previos sin cuenta: solo existe en instalaciones SQLite
def test_local_first_run_is_a_plain_account_form_without_key(store):
    """Instalación local, navegador en el mismo equipo: solo correo y contraseña."""
    store.record_scan(target=A_SITE, mode="passive", score=60, grade="D", findings=[_finding()])
    app = create_app(store=store)
    assert not (store.path.parent / webapp.SETUP_KEY_FILENAME).exists()
    client = TestClient(app, follow_redirects=False, client=("127.0.0.1", 50000))
    page = client.get("/configuracion-inicial").text
    assert 'name="setup_key"' not in page and 'name="email"' in page
    token = _pre_csrf(client, "/configuracion-inicial")
    r = client.post("/configuracion-inicial", headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"},
                    data={"email": "admin@prueba.test", "password": "frase-larga-de-admin",
                          "password2": "frase-larga-de-admin", "csrf_token": token})
    assert r.status_code == 303
    admin = app.state.accounts.get_user_by_email("admin@prueba.test")
    assert admin.is_admin and admin.db_file == "__principal__"
    assert "sitio-de-ana" in client.get("/").text


def test_first_run_from_another_machine_still_needs_the_key(store):
    app = create_app(store=store)
    remote = TestClient(app, follow_redirects=False, client=("203.0.113.9", 50000))
    assert 'name="setup_key"' in remote.get("/configuracion-inicial").text
    token = _pre_csrf(remote, "/configuracion-inicial")
    r = remote.post("/configuracion-inicial", data={"email": "intruso@prueba.test", "password": "frase-larga-de-admin",
                                                    "password2": "frase-larga-de-admin", "csrf_token": token})
    assert r.status_code == 401 and app.state.accounts.count_users() == 0


def test_published_first_run_needs_the_key_even_locally(store):
    app = create_app(store=store, https=True)
    local = TestClient(app, base_url="https://testserver", follow_redirects=False, client=("127.0.0.1", 50000))
    assert 'name="setup_key"' in local.get("/configuracion-inicial").text


@sqlite_only  # datos previos sin cuenta: solo existe en instalaciones SQLite
def test_first_run_setup_needs_the_console_key_and_assigns_existing_data(store):
    store.record_scan(target=A_SITE, mode="passive", score=60, grade="D", findings=[_finding()])
    app = create_app(store=store, https=True)
    key_file = store.path.parent / webapp.SETUP_KEY_FILENAME
    assert key_file.exists()                                    # clave legible para quien instaló
    key = re.search(r"^([A-Za-z0-9_-]{20,})$", key_file.read_text(encoding="utf-8"), re.M).group(1)
    client = TestClient(app, base_url="https://testserver", follow_redirects=False)
    page = client.get("/configuracion-inicial").text
    assert webapp.SETUP_KEY_FILENAME in page and key not in page  # se indica dónde está, nunca la clave
    assert 'id="como-funciona"' in client.get("/").text            # portada pública
    assert client.get("/ingresar").headers["location"] == "/configuracion-inicial"
    data = {"email": "admin@prueba.test", "password": "frase-larga-de-admin", "password2": "frase-larga-de-admin"}
    bad = client.post("/configuracion-inicial", data={**data, "setup_key": "incorrecta",
                                                      "csrf_token": _pre_csrf(client, "/configuracion-inicial")})
    assert bad.status_code == 401 and app.state.accounts.count_users() == 0
    ok = client.post("/configuracion-inicial", data={**data, "setup_key": key,
                                                     "csrf_token": _pre_csrf(client, "/configuracion-inicial")})
    assert ok.status_code == 303
    admin = app.state.accounts.get_user_by_email("admin@prueba.test")
    assert admin.is_admin and admin.db_file == "__principal__"
    assert "sitio-de-ana" in client.get("/").text               # los datos existentes quedaron asignados
    # Ya usada: no se puede crear otra cuenta administradora por esta vía.
    assert TestClient(app, base_url="https://testserver", follow_redirects=False).get(
        "/configuracion-inicial").headers["location"] == "/ingresar"
    assert not app.state.accounts.check_setup_key(key)
    assert not key_file.exists()                                # usada: el archivo se borró


def test_non_admin_cannot_reach_user_administration(app, ana, beto):
    client = _client(app, beto)
    token = csrf_of(client)
    assert client.get("/admin/usuarios").status_code == 404
    assert client.post(f"/admin/usuarios/{ana.id}/estado", data={"csrf_token": token, "estado": "disabled"}).status_code == 404
    assert client.post(f"/admin/usuarios/{ana.id}/restablecer", data={"csrf_token": token}).status_code == 404
    assert app.state.accounts.get_user(ana.id).is_active


def test_admin_cannot_read_other_accounts_data(app, store, ana, beto):
    _store_of(store, beto).record_scan(
        target=B_SITE, mode="passive", score=90, grade="A", findings=[])
    admin = _client(app, ana)
    assert admin.get("/objetivo", params={"target": B_SITE}).status_code == 404
    assert "sitio-de-beto" not in admin.get("/admin/usuarios").text


def test_admin_cannot_disable_itself_and_actions_need_csrf(app, ana, beto):
    admin = _client(app, ana)
    r = admin.post(f"/admin/usuarios/{ana.id}/estado", data={"csrf_token": csrf_of(admin), "estado": "disabled"})
    assert "aviso=propia" in r.headers["location"]
    r = admin.post(f"/admin/usuarios/{beto.id}/estado", data={"csrf_token": "falso", "estado": "disabled"})
    assert "error-seguridad" in r.headers["location"] and app.state.accounts.get_user(beto.id).is_active


def test_password_reset_link_is_single_use_and_closes_sessions(app, ana, beto):
    beto_client = _client(app, beto)
    admin = _client(app, ana)
    page = admin.post(f"/admin/usuarios/{beto.id}/restablecer", data={"csrf_token": csrf_of(admin)}).text
    token = re.search(r"/restablecer\?token=([A-Za-z0-9_-]+)", page).group(1)
    assert token.encode() not in _db_bytes(app)
    client = _client(app)
    form = _pre_csrf(client, f"/restablecer?token={token}")
    r = client.post("/restablecer", data={"token": token, "password": "nueva-frase-de-beto",
                                          "password2": "nueva-frase-de-beto", "csrf_token": form})
    assert r.status_code == 303
    assert beto_client.get("/nuevo").status_code == 307
    assert _client(app).get(f"/restablecer?token={token}").status_code == 400   # ya usado
    assert _real_login(_client(app), "beto@prueba.test", "nueva-frase-de-beto").status_code == 303


def test_csrf_token_belongs_to_the_session(app, ana, beto):
    ana_token = csrf_of(_client(app, ana))
    beto_client = _client(app, beto)
    r = beto_client.post("/prioridades", data={"csrf_token": ana_token, "p_cookies": "alta"})
    assert "error-seguridad" in r.headers["location"]


def test_scan_form_requires_csrf(app, ana, _no_real_scans):
    client = _client(app, ana)
    r = client.post("/escanear", data={"target": "https://nuevo.test", "mode": "passive"})
    assert "error-seguridad" in r.headers["location"] and not _no_real_scans


def test_cross_site_fetch_metadata_is_rejected(app, ana):
    client = _client(app, ana)
    r = client.post("/prioridades", data={"csrf_token": csrf_of(client), "p_cookies": "alta"},
                    headers={"Sec-Fetch-Site": "cross-site"})
    assert "error-seguridad" in r.headers["location"]


# ---------------------------------------------------------------------------
# 4. SSRF y validación de objetivos
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    "http://127.0.0.1/", "http://localhost:8000/", "http://LOCALHOST./", "http://[::1]/", "http://0.0.0.0/",
    "http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.1/", "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/", "http://[fd00::1]/", "http://[::ffff:127.0.0.1]/", "http://0x7f000001/",
    "http://2130706433/", "http://intranet/", "http://servidor.local/", "http://app.internal/",
    "https://usuario:clave@ejemplo.cl/", "ftp://ejemplo.cl/", "file:///etc/passwd", "gopher://ejemplo.cl/",
    "https://ejemplo.cl:99999/", "https://ejemplo .cl/",
])
def test_target_validation_rejects_internal_and_malformed_urls(target):
    assert _target_problem(target) is not None


@pytest.mark.parametrize("target", ["https://ejemplo.cl", "http://www.ejemplo.cl:8080/ruta?q=1", "https://8.8.8.8/"])
def test_target_validation_accepts_public_urls(target):
    assert _target_problem(target) is None


def test_scan_form_refuses_private_targets(app, ana, _no_real_scans):
    client = _client(app, ana)
    r = client.post("/escanear", data={"target": "http://169.254.169.254/", "mode": "passive",
                                       "csrf_token": csrf_of(client)})
    assert r.status_code == 400 and "privadas" in r.text and not _no_real_scans


@pytest.mark.parametrize("ip,public", [
    ("127.0.0.1", False), ("10.1.2.3", False), ("169.254.169.254", False), ("192.168.0.1", False),
    ("100.64.0.1", False), ("::1", False), ("fe80::1", False), ("fd12::1", False), ("::ffff:10.0.0.1", False),
    ("224.0.0.1", False), ("8.8.8.8", True), ("2606:4700:4700::1111", True),
])
def test_ip_classification(ip, public):
    assert net_guard.is_public_ip(ip) is public


def test_http_client_never_connects_to_a_local_listener():
    """Servidor TCP real en 127.0.0.1: el cliente del escáner no debe llegar a él."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(0.5)
    port = server.getsockname()[1]

    async def fetch():
        async with HttpClient() as http:
            return await http.get(f"http://127.0.0.1:{port}/")

    try:
        outcome = asyncio.run(fetch())
        assert outcome.error == FetchError.UNREACHABLE
        with pytest.raises(socket.timeout):
            server.accept()                                     # nadie se conectó
    finally:
        server.close()


def test_dns_names_resolving_to_private_ips_are_blocked(monkeypatch):
    """DNS rebinding: un nombre "público" que resuelve a una IP interna."""
    def fake_getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(net_guard.BlockedDestinationError):
        net_guard.resolve_public_sync("publico.example", 443)

    async def resolve():
        loop = asyncio.get_running_loop()

        async def fake_async(host, port, **k):
            return fake_getaddrinfo(host, port)
        loop.getaddrinfo = fake_async
        return await net_guard.resolve_public("publico.example", 443)

    with pytest.raises(net_guard.BlockedDestinationError):
        asyncio.run(resolve())


def test_every_connection_including_redirects_uses_the_guarded_backend():
    http = HttpClient()
    try:
        transport = http._client._transport
        assert isinstance(transport._pool._network_backend, net_guard.GuardedNetworkBackend)
        assert http._client._trust_env is False                # un proxy del entorno no la evita
        assert not http._client._mounts                         # ninguna ruta alternativa sin validar
    finally:
        asyncio.run(http.aclose())


def test_guarded_backend_refuses_local_names_before_connecting():
    async def connect():
        return await net_guard.GuardedNetworkBackend().connect_tcp("localhost", 80)

    with pytest.raises(net_guard.BlockedDestinationError):
        asyncio.run(connect())


def test_tls_check_socket_is_guarded():
    with pytest.raises(OSError):
        net_guard.guarded_create_connection("127.0.0.1", 443, 1.0)


def test_response_body_is_capped_while_streaming():
    import respx
    import httpx

    big = b"x" * (MAX_BODY_BYTES + 1024 * 1024)

    async def fetch():
        async with HttpClient() as http:
            return await http.get("https://grande.example/")

    with respx.mock:
        respx.get("https://grande.example/").mock(return_value=httpx.Response(200, content=big))
        outcome = asyncio.run(fetch())
    assert outcome.ok and len(outcome.response.content) == MAX_BODY_BYTES


# ---------------------------------------------------------------------------
# 5. Límites contra abuso
# ---------------------------------------------------------------------------

def test_concurrent_scan_limit_per_account(app, ana, _no_real_scans):
    for i in range(webapp.MAX_RUNNING_PER_USER):
        app.state.jobs[f"j{i}"] = ScanJob(id=f"j{i}", target=A_SITE, mode="passive", modules="all",
                                          rate_limit=2, owner_id=ana.id)
    client = _client(app, ana)
    r = client.post("/escanear", data={"target": "https://nuevo.test", "mode": "passive", "csrf_token": csrf_of(client)})
    assert r.status_code == 400 and "análisis en curso" in r.text and not _no_real_scans


def test_rate_limit_parameter_cannot_go_below_the_minimum(app, ana, _no_real_scans):
    client = _client(app, ana)
    client.post("/escanear", data={"target": "https://nuevo.test", "mode": "passive", "rate_limit": "0",
                                   "csrf_token": csrf_of(client)})
    client.post("/escanear", data={"target": "https://otro-nuevo.test", "mode": "passive", "rate_limit": "nan",
                                   "csrf_token": csrf_of(client)})
    assert [job.rate_limit for _, job in _no_real_scans] == [2.0, 2.0]


def test_oversized_request_body_is_rejected(app, ana):
    client = _client(app, ana)
    r = client.post("/prioridades", content=b"a=" + b"x" * (webapp.MAX_BODY_BYTES + 10),
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


# ---------------------------------------------------------------------------
# 6. Cabeceras, caché y errores
# ---------------------------------------------------------------------------

def test_security_headers_and_csp_nonce(app, ana):
    r = _client(app, ana).get("/")
    csp = r.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f'<script nonce="{nonce}">' in r.text
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp and "unsafe-eval" not in csp
    assert "script-src 'self' 'nonce-" in csp and "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "server" not in r.headers


def test_inline_scripts_all_carry_the_nonce(app, ana, store):
    client = _client(app, ana)
    for path in ("/", f"/objetivo?target={A_SITE}", "/cuenta", "/admin/usuarios"):
        html = client.get(path).text
        for tag in re.findall(r"<script(?![^>]*\bsrc=)(?![^>]*application/json)[^>]*>", html):
            assert "nonce=" in tag, (path, tag)
    html = _client(app).get("/ingresar").text
    assert all("nonce=" in t for t in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html))


def test_hsts_only_when_https(store):
    app = create_app(store=store, https=True)
    user = make_user(app, "ana@prueba.test", admin=True, main_store=True)
    client = TestClient(app, base_url="https://testserver", follow_redirects=False)
    login(client, user)
    r = client.get("/")
    assert "max-age=31536000" in r.headers["strict-transport-security"]
    r = _real_login(TestClient(app, base_url="https://testserver", follow_redirects=False),
                    "ana@prueba.test", TEST_PASSWORD)
    cookie = next(h for h in r.headers.get_list("set-cookie") if h.startswith(SESSION_COOKIE + "="))
    assert "secure" in cookie.lower()


def test_static_files_keep_cache_and_api_schema_is_not_published(app):
    anon = _client(app)
    assert "no-store" not in anon.get("/static/app.css").headers.get("cache-control", "")
    assert anon.get("/openapi.json").status_code == 404
    assert anon.get("/docs").status_code == 404


def test_health_endpoint_reveals_nothing(app):
    assert _client(app).get("/api/salud").json() == {"status": "ok"}


def test_validation_errors_do_not_echo_input(app, ana):
    payload = "<script>alert('x')</script>"
    r = _client(app, ana).get("/objetivo", params={"target": A_SITE, "version": payload})
    assert r.status_code == 422 and payload not in r.text and "alert" not in r.text


def test_unexpected_errors_do_not_leak_internals(app, ana, store, monkeypatch):
    def boom(*a, **k):
        raise sqlite3.OperationalError("no such table: C:/ruta/secreta/tabla_interna")

    monkeypatch.setattr(ScanStore, "active_targets", boom)
    client = TestClient(app, raise_server_exceptions=False)
    login(client, ana)
    r = client.get("/")
    assert r.status_code == 500
    assert "ruta/secreta" not in r.text and "OperationalError" not in r.text and "Traceback" not in r.text


def test_failed_job_shows_a_generic_message(store, monkeypatch):
    class Exploding:
        def __init__(self, **_): pass
        def register_module(self, _): pass

        async def scan(self, request):
            raise RuntimeError("C:/ruta/interna clave=SECRETO")

    monkeypatch.setattr(webapp, "Engine", Exploding)
    job = ScanJob(id="x", target=A_SITE, mode="passive", modules="all", rate_limit=2)
    # El fixture autouse reemplaza _run_job; aquí se usa la implementación real.
    asyncio.run(_REAL_RUN_JOB(store, job, authorization=None, record=False))
    assert job.status == "error"
    assert "SECRETO" not in job.error and "ruta" not in job.error and "RuntimeError" not in job.error


#: Implementación real, capturada al importar (antes de que el fixture la reemplace).
_REAL_RUN_JOB = webapp._run_job


def test_user_supplied_text_is_escaped_in_admin_page(app, ana):
    evil = '<img src=x onerror=alert(1)>'
    app.state.accounts.create_user(email="xss@prueba.test", password="frase-larga-de-prueba", name=evil)
    html = _client(app, ana).get("/admin/usuarios").text
    assert evil not in html and "&lt;img" in html


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd",
                                 "https://externo.example/logo.png", "ftp://x/y"])
def test_pdf_renderer_cannot_fetch_external_resources(url):
    from idata_sentinel.reporting.pdf_export import offline_url_fetcher

    with pytest.raises(ValueError):
        offline_url_fetcher()(url)


def test_sitemap_rejects_entities_even_after_long_comments():
    from idata_sentinel.core import sitemap

    bomb = ("<!--" + "x" * 5000 + "-->"
            '<!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><urlset>&b;</urlset>')
    with pytest.raises(ValueError):
        sitemap._safe_fromstring(bomb)


def test_accounts_database_lives_next_to_the_main_one(tmp_path):
    assert accounts_path_for(tmp_path / "idata_sentinel.db").name == "idata_sentinel.cuentas.db"
