"""Créditos y niveles de cuenta (cuentas ficticias, bases temporales, reloj simulado).

Ninguna prueba toca la base real ni se conecta a sitios externos.
"""
from __future__ import annotations

import asyncio
import socket
import sqlite3
import threading
from datetime import datetime, timezone

import os
import re

import pytest
from fastapi.testclient import TestClient

from idata_sentinel.core import domain_verify
from idata_sentinel.interfaces.webapp import ScanJob, _record_job_metrics, create_app
from idata_sentinel.storage import credits as credits_mod
from idata_sentinel.storage.accounts import AccountStore
from idata_sentinel.storage.credits import (
    CreditError, CreditStore, InsufficientCredits, LimitReached, last_boundary, next_boundary,
)
from idata_sentinel.storage.db import ScanStore
from idata_sentinel.storage.domain_verification import DomainVerifications
from tests.auth_helpers import csrf_of, login, make_user

ALL = ["vuln_identification", "asset_inventory", "data_privacy"]
TZ = "America/Santiago"
HOUR = 3600.0


def utc(*a) -> float:
    return datetime(*a, tzinfo=timezone.utc).timestamp()


class Clock:
    def __init__(self, t: float) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture()
def clock():
    # Martes 15-dic-2026 15:00 UTC (12:00 en Chile, horario de verano −3).
    return Clock(utc(2026, 12, 15, 15, 0))


@pytest.fixture()
def env(tmp_path, clock):
    accounts = AccountStore(tmp_path / "prueba.cuentas.db")
    admin = accounts.create_user(email="admin@ejemplo.test", password="Clave-de-prueba-123", role="admin",
                                 status="active")
    ana = accounts.create_user(email="ana@ejemplo.test", password="Clave-de-prueba-123", status="active")
    return CreditStore(accounts.path, clock=clock), admin, ana


def spend(credits, user_id, amount, key):
    credits.capture(credits.reserve(user_id, amount, operation="scan", idem_key=key).id)


def plan_id(credits, code):
    return credits.plan_by_code(code)["id"]


# -- esquema, niveles base y créditos iniciales --------------------------------

def test_three_system_tiers_and_switches_off(env):
    credits, _, ana = env
    codes = {p["code"]: p for p in credits.plans()}
    assert set(codes) == {"standard", "premium", "admin"}
    assert codes["standard"]["cap"] == 30 and codes["standard"]["refill_mode"] == "weekly_reset"
    assert codes["premium"]["refill_amount"] == 2 and codes["premium"]["refill_interval_s"] == 3600
    assert codes["admin"]["refill_mode"] == "unlimited"
    assert set(codes["premium"]["features"]) == {"compare", "audit"} and codes["standard"]["features"] == []
    assert not credits.enforced() and not credits.restrictions_enforced()


def test_initial_credits_are_granted_only_once(env):
    credits, _, ana = env
    assert credits.balance(ana.id) == 30
    assert credits.balance(ana.id) == 30
    CreditStore(credits.path, clock=credits.clock)  # reabrir no vuelve a migrar ni a asignar
    assert [r["kind"] for r in credits.history(user_id=ana.id)] == ["initial"]


# -- migración desde la fase 2 (mesada) ----------------------------------------

@pytest.mark.skipif(os.environ.get("IDATA_SENTINEL_TEST_PG") == "1", reason="migración de bases SQLite antiguas")
def test_migration_from_phase2_keeps_history_and_balances(tmp_path, clock):
    accounts = AccountStore(tmp_path / "v1.cuentas.db")
    admin = accounts.create_user(email="admin@ejemplo.test", password="Clave-de-prueba-123", role="admin",
                                 status="active")
    ana = accounts.create_user(email="ana@ejemplo.test", password="Clave-de-prueba-123", status="active")
    beto = accounts.create_user(email="beto@ejemplo.test", password="Clave-de-prueba-123", status="active")
    # Base tal como quedó en la fase 2: tablas v1, mesada de 30 para ana, nada para beto.
    conn = sqlite3.connect(accounts.path)
    conn.executescript(credits_mod.SCHEMA)
    conn.execute("INSERT INTO credit_plans (name, monthly_allowance, created_at, updated_at) VALUES ('Estándar', 0, 1, 1)")
    conn.execute("INSERT INTO credit_role_plans VALUES ('user', 1), ('admin', 1)")
    conn.execute("INSERT INTO credit_accounts (user_id, plan_id, balance, monthly_allowance, allowance_period, updated_at)"
                 " VALUES (?, 1, 30, 30, '2026-12', 1), (?, 1, 0, NULL, '2026-12', 1), (?, 1, 0, NULL, '2026-12', 1)",
                 (ana.id, admin.id, beto.id))
    conn.execute("INSERT INTO credit_ledger (at, user_id, kind, delta, balance_after, reason)"
                 " VALUES (1, ?, 'allowance', 30, 30, 'Mesada 2026-12')", (ana.id,))
    conn.commit()
    conn.close()

    credits = CreditStore(accounts.path, clock=clock)
    first = credits.history(user_id=ana.id)
    assert first[-1]["id"] == 1 and first[-1]["kind"] == "allowance"  # historial original intacto
    s = credits.summary(ana.id)
    assert s["plan_code"] == "standard" and s["balance"] == 30
    assert credits.summary(admin.id)["unlimited"]
    assert credits.balance(beto.id) == 30  # sin créditos previos: recibe los iniciales una vez
    change = credits.tier_changes(ana.id)[0]
    assert change["from_plan"] == "Mesada mensual (fase 2)" and change["to_plan"] == "Estándar"
    assert credits.verify_all() == []
    counts = len(credits.history(limit=500))
    CreditStore(accounts.path, clock=clock)  # la migración no se repite
    assert len(credits.history(limit=500)) == counts


# -- calendario de Chile y renovación semanal -----------------------------------

def test_monday_boundary_follows_chile_daylight_saving():
    # Abril 2026 (horario de invierno, −4): lunes 6-abr 00:00 = 04:00 UTC.
    assert last_boundary(utc(2026, 4, 7, 12), weekday=0, at="00:00", tz=TZ) == utc(2026, 4, 6, 4)
    # Septiembre 2026 (horario de verano, −3): lunes 7-sep 00:00 = 03:00 UTC.
    assert last_boundary(utc(2026, 9, 8, 12), weekday=0, at="00:00", tz=TZ) == utc(2026, 9, 7, 3)
    # Semana del cambio de abril: del lunes 30-mar (−3) al lunes 6-abr (−4) hay 7 días y 1 hora.
    assert next_boundary(utc(2026, 3, 31, 12), weekday=0, at="00:00", tz=TZ) == utc(2026, 4, 6, 4)
    assert last_boundary(utc(2026, 4, 6, 3, 59), weekday=0, at="00:00", tz=TZ) == utc(2026, 3, 30, 3)


def test_weekly_renewal_tops_up_without_accumulating(env, clock):
    credits, _, ana = env
    spend(credits, ana.id, 25, "s1")
    assert credits.balance(ana.id) == 5
    clock.t = utc(2026, 12, 21, 2, 59)  # domingo 23:59 en Chile
    assert credits.balance(ana.id) == 5
    clock.t = utc(2026, 12, 21, 3, 0)  # lunes 00:00 en Chile
    assert credits.balance(ana.id) == 30
    clock.t = utc(2027, 1, 11, 12)  # tres semanas después, sin usar créditos
    assert credits.balance(ana.id) == 30
    assert [r["kind"] for r in credits.history(user_id=ana.id)].count("renewal") == 1
    assert credits.verify(ana.id)


# -- regeneración Premium, créditos adicionales y pausa ----------------------

def test_premium_regenerates_two_per_hour_up_to_cap(env, clock):
    credits, admin, ana = env
    credits.set_user_plan(ana.id, plan_id(credits, "premium"), actor_id=admin.id, reason="Prueba")
    spend(credits, ana.id, 20, "p1")
    assert credits.balance(ana.id) == 10
    clock.t += HOUR
    assert credits.balance(ana.id) == 12
    clock.t += 0.5 * HOUR
    assert credits.balance(ana.id) == 12
    clock.t += 0.5 * HOUR
    assert credits.balance(ana.id) == 14
    clock.t += 50 * HOUR
    assert credits.balance(ana.id) == 30  # nunca pasa del tope
    clock.t += 10 * HOUR  # horas en el tope: no se acumulan
    spend(credits, ana.id, 1, "p2")
    clock.t += 0.9 * HOUR
    assert credits.balance(ana.id) == 29
    clock.t += 0.1 * HOUR
    assert credits.balance(ana.id) == 30
    assert credits.verify(ana.id)


def test_extra_credits_pause_regeneration_until_below_cap(env, clock):
    credits, admin, ana = env
    credits.set_user_plan(ana.id, plan_id(credits, "premium"), actor_id=admin.id, reason="Prueba")
    assert credits.grant(ana.id, 10, actor_id=admin.id, reason="Adicionales") == 40
    clock.t += 5 * HOUR
    assert credits.balance(ana.id) == 40  # en pausa
    s = credits.summary(ana.id)
    assert s["extra"] == 10 and "pausa" in s["next"]["text"]
    spend(credits, ana.id, 15, "e1")
    assert credits.balance(ana.id) == 25
    clock.t += HOUR
    assert credits.balance(ana.id) == 27  # se reanudó desde que bajó del tope


# -- cambios de nivel ---------------------------------------------------------

def test_tier_changes_never_create_credits(env, clock):
    credits, admin, ana = env
    spend(credits, ana.id, 25, "t1")
    premium, standard = plan_id(credits, "premium"), plan_id(credits, "standard")
    credits.set_user_plan(ana.id, premium, actor_id=admin.id, reason="Subida")
    assert credits.balance(ana.id) == 5
    credits.set_user_plan(ana.id, standard, actor_id=admin.id, reason="Bajada")
    assert credits.balance(ana.id) == 5  # ida y vuelta: sin recarga regalada
    clock.t = utc(2026, 12, 21, 3, 0)  # lunes
    assert credits.balance(ana.id) == 30
    with pytest.raises(CreditError):
        credits.set_user_plan(ana.id, premium, actor_id=admin.id, reason="  ")
    assert len(credits.tier_changes(ana.id)) == 2 and credits.verify(ana.id)


def test_admin_tier_is_bound_to_admin_role(env):
    credits, admin, ana = env
    with pytest.raises(CreditError):
        credits.set_user_plan(ana.id, plan_id(credits, "admin"), actor_id=admin.id, reason="Intento")
    with pytest.raises(CreditError):
        credits.set_user_plan(admin.id, plan_id(credits, "standard"), actor_id=admin.id, reason="Intento")
    with pytest.raises(CreditError):
        credits.set_role_plan("user", plan_id(credits, "admin"))
    p = credits.plan_by_code("premium")
    with pytest.raises(CreditError):  # ningún nivel puede volverse ilimitado
        credits.save_plan(plan_id=p["id"], name="Premium", cap=30, refill_mode="unlimited", refill_amount=0,
                          refill_interval_s=0, renewal_weekday=0, renewal_time="00:00")


def test_admin_is_exempt_and_stats_are_separated(env):
    credits, _, ana = env
    hold = credits.reserve(env[1].id, 5, operation="scan", idem_key="adm")
    assert hold.exempt and credits.capture(hold.id)
    spend(credits, ana.id, 3, "u1")
    stats = credits.stats()
    assert (stats["real_ops"], stats["real_credits"]) == (1, 3)
    assert (stats["exempt_ops"], stats["exempt_credits"]) == (1, 5)
    assert credits.summary(env[1].id)["unlimited"]


def test_tier_parameters_are_configurable(env, clock):
    credits, admin, ana = env
    p = credits.plan_by_code("premium")
    credits.save_plan(plan_id=p["id"], name="Premium", cap=40, refill_mode="hourly_regen", refill_amount=5,
                      refill_interval_s=1800, renewal_weekday=0, renewal_time="00:00", features=("compare",))
    credits.set_user_plan(ana.id, p["id"], actor_id=admin.id, reason="Prueba")
    clock.t += 1800
    assert credits.balance(ana.id) == 35
    assert credits.plan_by_code("premium")["features"] == ["compare"]


# -- excepciones temporales ------------------------------------------------------

def test_temporary_feature_exception_expires(env, clock):
    credits, admin, ana = env
    assert not credits.allowed(ana.id, "compare")
    oid = credits.add_override(ana.id, kind="feature", key="compare", value=1, reason="Uso previo de Comparar",
                               actor_id=admin.id, days=30)
    assert credits.allowed(ana.id, "compare") and not credits.allowed(ana.id, "audit")
    o = credits.overrides(ana.id)[0]
    assert o["actor_id"] == admin.id and o["expires_at"] == pytest.approx(clock.t + 30 * 86400)
    clock.t += 29 * 86400
    assert credits.overrides(ana.id)[0]["days_left"] == 1
    clock.t += 1 * 86400 + 1
    assert not credits.allowed(ana.id, "compare")
    assert credits.overrides(ana.id)[0]["state"] == "Vencida"  # no se borra
    assert len(credits.history(user_id=ana.id)) >= 1 and oid
    assert credits.allowed(admin.id, "compare") and credits.allowed(admin.id, "audit")


def test_quota_exception_changes_cap(env, clock):
    credits, admin, ana = env
    credits.add_override(ana.id, kind="cap", value=50, reason="Proyecto especial", actor_id=admin.id, days=10)
    spend(credits, ana.id, 30, "q1")
    clock.t = utc(2026, 12, 21, 3, 0)
    assert credits.balance(ana.id) == 50


# -- cobros, reembolsos y concurrencia -------------------------------------------

def test_reserve_capture_release_and_idempotency(env):
    credits, _, ana = env
    hold = credits.reserve(ana.id, 3, operation="scan", idem_key="form-1")
    again = credits.reserve(ana.id, 3, operation="scan", idem_key="form-1")  # doble clic
    assert again.id == hold.id and credits.balance(ana.id) == 27
    assert credits.capture(hold.id) and not credits.release(hold.id)
    failed = credits.reserve(ana.id, 5, operation="scan", idem_key="form-2")
    assert credits.release(failed.id, reason="el análisis falló") and credits.balance(ana.id) == 27
    with pytest.raises(InsufficientCredits):
        credits.reserve(ana.id, 28, operation="scan", idem_key="form-3")
    assert credits.verify(ana.id)


def test_stale_holds_are_returned_on_restart(env):
    credits, _, ana = env
    credits.reserve(ana.id, 30, operation="scan", idem_key="interrumpido")
    assert credits.balance(ana.id) == 0
    assert CreditStore(credits.path, clock=credits.clock).release_stale() == 1
    assert credits.balance(ana.id) == 30


def test_simultaneous_requests_never_overspend(env):
    credits, _, ana = env
    ok, errors = [], []

    def worker(i):
        try:
            credits.reserve(ana.id, 5, operation="scan", idem_key=f"k{i}")
            ok.append(i)
        except InsufficientCredits:
            errors.append(i)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(ok) == 6 and len(errors) == 6
    assert credits.balance(ana.id) == 0 and credits.verify(ana.id)


def test_plan_limits(env):
    credits, _, ana = env
    with credits._tx() as conn:
        conn.execute("UPDATE credit_plans SET daily_limit = 5, max_concurrent = 2 WHERE code = 'standard'")
    credits.reserve(ana.id, 2, operation="scan", idem_key="a")
    credits.reserve(ana.id, 2, operation="scan", idem_key="b")
    with pytest.raises(LimitReached):
        credits.reserve(ana.id, 1, operation="scan", idem_key="c")
    with credits._tx() as conn:
        conn.execute("UPDATE credit_plans SET max_concurrent = NULL")
    with pytest.raises(LimitReached):
        credits.reserve(ana.id, 2, operation="scan", idem_key="d")


def test_quote_is_mode_plus_modules(env):
    credits, admin, _ = env
    assert credits.quote(mode="passive", modules=["vuln_identification"]).total == 1
    assert credits.quote(mode="passive", modules=ALL).total == 3
    assert credits.quote(mode="audit", modules=ALL).total == 5
    assert credits.quote(mode="passive", modules=["modulo_nuevo"]).total == 1
    credits.set_cost("op:rescan_discount_pct", 50, actor_id=admin.id)
    assert credits.quote(mode="passive", modules=ALL, rescan=True).total == 2


def test_job_metrics_are_recorded_without_site_data(env):
    credits, _, ana = env
    job = ScanJob(id="j", target="https://ejemplo.test", mode="passive", modules="all", rate_limit=2)
    job.metrics_sink = lambda **d: credits.record_metric(user_id=ana.id, kind="scan", mode="passive",
                                                         modules=ALL, quoted_cost=3, **d)
    job.status = "done"
    _record_job_metrics(job, None, 1.5)
    job.status = "running"
    _record_job_metrics(job, None, 0.2)
    with credits._read() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM scan_metrics ORDER BY id")]
    assert [r["outcome"] for r in rows] == ["done", "cancelled"]
    assert all("ejemplo.test" not in str(r) for r in rows)


# -- verificación de dominios -------------------------------------------------------

@pytest.mark.parametrize("bad", ["127.0.0.1", "[::1]", "localhost", "intranet", "servidor.local", "app.internal",
                                 "x.test", "usuario@ejemplo.cl", "ejemplo.cl:8080", "-malo.cl", "1.2.3.4"])
def test_domain_normalization_rejects_internal_names(bad):
    with pytest.raises(ValueError):
        domain_verify.normalize_domain(bad)


def test_domain_normalization_accepts_public_names():
    assert domain_verify.normalize_domain("https://Ejemplo.CL/ruta") == "ejemplo.cl"
    assert domain_verify.normalize_domain("ñandú.cl") == "xn--and-6ma2c.cl"


class _Resp:
    def __init__(self, status, body=b""):
        self.status_code, self.content = status, body


class _Outcome:
    def __init__(self, response):
        self.response = response

    @property
    def ok(self):
        return self.response is not None


class FakeHttp:
    def __init__(self, response):
        self.response, self.calls = response, []

    async def get(self, url, **kw):
        self.calls.append((url, kw))
        return _Outcome(self.response)


def test_file_check_uses_https_without_redirects():
    http = FakeHttp(_Resp(200, b"codigo-123\n"))
    ok, _ = asyncio.run(domain_verify.check_file("ejemplo.cl", "codigo-123", client=http))
    assert ok and http.calls[0][0] == "https://ejemplo.cl/.well-known/idata-sentinel.txt"
    assert http.calls[0][1]["follow_redirects"] is False
    ok, msg = asyncio.run(domain_verify.check_file("ejemplo.cl", "codigo-123", client=FakeHttp(_Resp(302))))
    assert not ok and "redirecci" in msg
    ok, _ = asyncio.run(domain_verify.check_file("ejemplo.cl", "codigo-123", client=FakeHttp(_Resp(200, b"otro"))))
    assert not ok


def test_file_check_blocks_private_and_rebinding_addresses(monkeypatch):
    """El nombre resuelve a una IP interna (o mezcla pública e interna): no se conecta."""
    def fake_getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", port))]

    async def run():
        loop = asyncio.get_running_loop()

        async def fake_async(host, port, *a, **k):
            return fake_getaddrinfo(host, port)
        loop.getaddrinfo = fake_async
        return await domain_verify.check_file("rebinding.ejemplo.cl", "codigo")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    ok, msg = asyncio.run(run())
    assert not ok and "No se pudo descargar" in msg


def test_dns_check_and_scope(env):
    class FakeResolver:
        async def txt(self, name):
            return credits_mod and type("A", (), {"failed": False, "values": ("v=spf1 -all",
                                                                              "idata-sentinel-verificacion=tok")})()
    ok, _ = asyncio.run(domain_verify.check_dns("ejemplo.cl", "tok", resolver=FakeResolver()))
    assert ok
    assert domain_verify.covers("ejemplo.cl", "dns", "www.ejemplo.cl")
    assert not domain_verify.covers("ejemplo.cl", "file", "www.ejemplo.cl")
    assert not domain_verify.covers("ejemplo.cl", "dns", "malo-ejemplo.cl")


def test_domain_verifications_are_per_account_and_expire(env, clock):
    credits, admin, ana = env
    domains = DomainVerifications(credits.path, clock=clock)
    v = domains.request(ana.id, "ejemplo.cl")
    assert domains.get(admin.id, v["id"]) is None  # otra cuenta no la ve
    domains.record_check(ana.id, v["id"], ok=True, method="dns", message="ok")
    assert domains.is_verified(ana.id, "www.ejemplo.cl") and not domains.is_verified(admin.id, "ejemplo.cl")
    clock.t += 91 * 86400
    assert not domains.is_verified(ana.id, "ejemplo.cl")


# -- web: paneles, permisos e interruptores ---------------------------------------

@pytest.fixture()
def web(tmp_path):
    app = create_app(store=ScanStore(tmp_path / "principal.db"))
    admin = make_user(app, "admin@prueba.test", admin=True, main_store=True)
    ana = make_user(app, "ana@prueba.test")
    return app, admin, ana


def _c(app, user):
    return login(TestClient(app, follow_redirects=False), user)


def _switch(app, key, on=True):
    with app.state.credits._tx() as conn:
        conn.execute("UPDATE settings SET value = ? WHERE key = ?", ("1" if on else "0", key))


def test_admin_panel_manages_tiers_and_exceptions(web):
    app, admin, ana = web
    c = _c(app, admin)
    page = c.get("/admin/creditos")
    assert page.status_code == 200 and "Premium" in page.text and "apagado" in page.text
    token = csrf_of(c, "/admin/creditos")
    premium = app.state.credits.plan_by_code("premium")["id"]
    assert c.post(f"/admin/creditos/usuario/{ana.id}/nivel",
                  data={"csrf_token": token, "nivel": str(premium), "motivo": ""}).status_code == 400
    c.post(f"/admin/creditos/usuario/{ana.id}/nivel", data={"csrf_token": token, "nivel": str(premium), "motivo": "Prueba"})
    assert app.state.credits.summary(ana.id)["plan_code"] == "premium"
    c.post(f"/admin/creditos/usuario/{ana.id}/otorgar",
           data={"csrf_token": token, "cantidad": "15", "tipo": "grant", "motivo": "Adicionales"})
    assert app.state.credits.balance(ana.id) == 45
    c.post(f"/admin/creditos/usuario/{ana.id}/excepcion",
           data={"csrf_token": token, "tipo": "feature", "operacion": "audit", "dias": "30", "motivo": "Piloto"})
    o = app.state.credits.overrides(ana.id)[0]
    c.post(f"/admin/creditos/excepcion/{o['id']}/revocar", data={"csrf_token": token})
    assert app.state.credits.overrides(ana.id)[0]["state"] == "Revocada"
    events = [e["event"] for e in app.state.accounts.recent_events(50)]
    assert {"creditos_nivel_usuario", "creditos_movimiento", "creditos_excepcion", "creditos_excepcion_revocada"} <= set(events)


def test_premium_users_get_no_admin_privileges(web):
    app, admin, ana = web
    app.state.credits.set_user_plan(ana.id, app.state.credits.plan_by_code("premium")["id"], actor_id=admin.id,
                                    reason="Prueba")
    c = _c(app, ana)
    token = csrf_of(c, "/cuenta")
    for path in ("/admin/creditos", "/admin/usuarios"):
        assert c.get(path).status_code in (303, 403, 404)
    r = c.post(f"/admin/creditos/usuario/{ana.id}/otorgar", data={"csrf_token": token, "cantidad": "99", "motivo": "x"})
    assert r.status_code in (303, 403, 404) and app.state.credits.balance(ana.id) == 30


def test_admin_forms_require_csrf(web):
    app, admin, ana = web
    c = _c(app, admin)
    r = c.post(f"/admin/creditos/usuario/{ana.id}/otorgar", data={"csrf_token": "x", "cantidad": "9", "motivo": "m"})
    assert r.status_code == 303 and "error-seguridad" in r.headers["location"]


def test_account_page_shows_tier_next_refill_and_expiring_exception(web):
    app, admin, ana = web
    app.state.credits.add_override(ana.id, kind="feature", key="compare", value=1, reason="Temporal",
                                   actor_id=admin.id, days=5)
    page = _c(app, ana).get("/cuenta").text
    assert "Nivel de cuenta" in page and "Estándar" in page and "lunes" in page
    assert "vence pronto" in page
    assert "data-credit-cost" in _c(app, ana).get("/nuevo").text


def test_restrictions_off_keep_current_behavior(web):
    app, _, ana = web
    c = _c(app, ana)
    r = c.get("/comparar")
    assert r.status_code == 200 and "está disponible en el nivel Premium" not in r.text


def test_restrictions_on_gate_compare_and_audit(web):
    app, admin, ana = web
    _switch(app, "tier_restrictions_enforced")
    c = _c(app, ana)
    assert "está disponible en el nivel Premium" in c.get("/comparar").text
    token = csrf_of(c, "/nuevo")
    r = c.post("/escanear", data={"csrf_token": token, "target": "https://ejemplo.cl", "mode": "audit",
                                  "authorized_by": "Ana", "contract": "OC-1", "i_have_authorization": "1"})
    assert r.status_code == 400 and "Premium" in r.text
    # Con excepción de Comparar, la comparación vuelve a estar disponible.
    app.state.credits.add_override(ana.id, kind="feature", key="compare", value=1, reason="Temporal",
                                   actor_id=admin.id, days=30)
    assert "está disponible en el nivel Premium" not in c.get("/comparar").text
    # Premium sin dominio verificado: la auditoría exige verificación.
    app.state.credits.set_user_plan(ana.id, app.state.credits.plan_by_code("premium")["id"], actor_id=admin.id,
                                    reason="Prueba")
    r = c.post("/escanear", data={"csrf_token": token, "target": "https://ejemplo.cl", "mode": "audit",
                                  "authorized_by": "Ana", "contract": "OC-1", "i_have_authorization": "1"})
    assert r.status_code == 400 and "verificar la propiedad" in r.text
    # El administrador no tiene restricciones de nivel.
    assert "está disponible en el nivel Premium" not in _c(app, admin).get("/comparar").text


def test_domain_page_is_per_account(web):
    app, admin, ana = web
    c = _c(app, ana)
    token = csrf_of(c, "/verificar-dominio")
    c.post("/verificar-dominio", data={"csrf_token": token, "dominio": "sitio-ana.cl"})
    assert "sitio-ana.cl" in c.get("/verificar-dominio").text
    assert "sitio-ana.cl" not in _c(app, admin).get("/verificar-dominio").text
    r = c.post("/verificar-dominio", data={"csrf_token": token, "dominio": "192.168.1.1"})
    assert r.status_code == 400


# -- cambio de rol desde «Cuentas de usuario» -------------------------------------

def test_admin_can_change_roles_and_tier_follows(web):
    app, admin, ana = web
    c = _c(app, admin)
    token = csrf_of(c, "/admin/usuarios")
    assert "Hacer administrador" in c.get("/admin/usuarios").text
    r = c.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": token, "rol": "admin"})
    assert r.status_code == 303 and "aviso=rol" in r.headers["location"]
    assert app.state.accounts.get_user(ana.id).role == "admin"
    assert app.state.credits.summary(ana.id)["plan_code"] == "admin"
    r = c.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": token, "rol": "user"})
    assert app.state.accounts.get_user(ana.id).role == "user"
    assert app.state.credits.summary(ana.id)["plan_code"] == "standard"
    events = [e["event"] for e in app.state.accounts.recent_events(20)]
    assert events.count("cuenta_rol_cambiado") == 2


def test_role_change_guards(web):
    app, admin, ana = web
    c = _c(app, admin)
    token = csrf_of(c, "/admin/usuarios")
    r = c.post(f"/admin/usuarios/{admin.id}/rol", data={"csrf_token": token, "rol": "user"})
    assert "rol-propio" in r.headers["location"] and app.state.accounts.get_user(admin.id).is_admin
    r = c.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": "x", "rol": "admin"})
    assert "error-seguridad" in r.headers["location"] and not app.state.accounts.get_user(ana.id).is_admin
    assert c.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": token, "rol": "root"}).status_code == 404
    # Una cuenta sin administración no puede cambiar roles.
    other = _c(app, ana)
    t2 = csrf_of(other, "/cuenta")
    r = other.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": t2, "rol": "admin"})
    assert r.status_code in (303, 403, 404) and not app.state.accounts.get_user(ana.id).is_admin


def test_role_change_closes_sessions(web):
    app, admin, ana = web
    user_client = _c(app, ana)
    assert user_client.get("/cuenta").status_code == 200
    c = _c(app, admin)
    c.post(f"/admin/usuarios/{ana.id}/rol", data={"csrf_token": csrf_of(c, "/admin/usuarios"), "rol": "admin"})
    assert user_client.get("/cuenta").status_code in (303, 307)  # debe volver a ingresar

# -- interruptores desde el panel y avisos de cuentas nuevas ----------------------

def test_admin_turns_switches_on_and_off_from_panel(web):
    app, admin, ana = web
    c = _c(app, admin)
    token = csrf_of(c, "/admin/creditos")
    r = c.post("/admin/creditos/interruptores", data={"csrf_token": token, "cobro": "1", "restricciones": "1"})
    assert r.status_code == 303 and "aviso=interruptores" in r.headers["location"]
    assert app.state.credits.enforced() and app.state.credits.restrictions_enforced()
    c.post("/admin/creditos/interruptores", data={"csrf_token": token, "cobro": "1"})
    assert app.state.credits.enforced() and not app.state.credits.restrictions_enforced()
    # Sin CSRF o sin ser admin, no cambia nada.
    c.post("/admin/creditos/interruptores", data={"csrf_token": "x"})
    assert app.state.credits.enforced()
    assert _c(app, ana).post("/admin/creditos/interruptores",
                             data={"csrf_token": token}).status_code == 404
    assert app.state.credits.enforced()


def test_pending_registrations_show_a_badge_and_email_the_admins(web, monkeypatch):
    import idata_sentinel.interfaces.webapp as webapp_mod
    app, admin, ana = web
    sent = []
    monkeypatch.setenv("IDATA_SMTP_HOST", "smtp.ejemplo.test")
    monkeypatch.setenv("IDATA_SMTP_FROM", "avisos@ejemplo.test")
    monkeypatch.setattr(webapp_mod.EmailNotifier, "_smtp_send", lambda self, msg: sent.append(msg))
    client = TestClient(app, follow_redirects=False)
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/registro").text).group(1)
    r = client.post("/registro", data={"email": "nueva@prueba.test", "name": "Nueva", "password": "frase-larga-de-prueba",
                                       "password2": "frase-larga-de-prueba", "acepto": "1", "csrf_token": token})
    assert r.status_code == 303
    assert app.state.accounts.count_pending() == 1
    assert 'class="side-badge"' in _c(app, admin).get("/admin/creditos").text
    assert len(sent) == 1
    msg = sent[0]
    assert msg["To"] == "admin@prueba.test" and "nueva@prueba.test" in msg.get_content()
    assert "frase-larga-de-prueba" not in msg.get_content()      # nunca la contraseña


def test_scans_spend_credits_when_enabled_and_refund_failures(web, monkeypatch):
    import idata_sentinel.interfaces.webapp as webapp_mod
    app, admin, ana = web
    outcome = {"status": "done"}

    async def fake_run_job(store, job, *, authorization, record):
        job.status = outcome["status"]
        webapp_mod._record_job_metrics(job, None, 0.1)

    monkeypatch.setattr(webapp_mod, "_run_job", fake_run_job)
    monkeypatch.setattr(webapp_mod, "_target_problem", lambda target: None)  # sin DNS real
    credits = app.state.credits
    _switch(app, "credits_enforced", True)
    c = _c(app, ana)
    before = credits.summary(ana.id)["balance"]

    def scan():
        return c.post("/escanear", data={"target": "https://sitio-de-prueba.test", "mode": "passive",
                                         "csrf_token": csrf_of(c, "/nuevo"), "record": "1"})
    assert scan().status_code == 303
    cost = credits.quote(mode="passive", modules=list(webapp_mod.SCAN_MODULES)).total
    after = credits.summary(ana.id)["balance"]
    assert 0 < before - after <= cost                            # cobrado (reanálisis puede tener descuento)

    outcome["status"] = "error"                                  # falla: se devuelve todo
    assert scan().status_code == 303
    assert credits.summary(ana.id)["balance"] == after

    with credits._tx() as conn:                                  # sin saldo: no se inicia
        conn.execute("UPDATE credit_accounts SET balance = 0 WHERE user_id = ?", (ana.id,))
    r = scan()
    assert r.status_code == 400 and "créditos suficientes" in r.text

    # El admin nunca gasta.
    a = _c(app, admin)
    assert a.post("/escanear", data={"target": "https://sitio-de-prueba.test", "mode": "passive",
                                     "csrf_token": csrf_of(a, "/nuevo"), "record": "1"}).status_code == 303
    assert credits.summary(admin.id)["unlimited"]
