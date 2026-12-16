"""Funciones ampliadas de la app web: informes, comparador, prioridades,
historial/versiones y centro de ayuda. Solo datos ficticios y bases temporales."""
from __future__ import annotations

import re
import warnings
from urllib.parse import quote

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from fastapi.testclient import TestClient  # noqa: E402

from idata_sentinel.interfaces import webapp  # noqa: E402
from idata_sentinel.interfaces.webapp import create_app, pdf_available  # noqa: E402
from tests.auth_helpers import scan_store, owner_client  # noqa: E402
from idata_sentinel.scoring import custom_score  # noqa: E402
from idata_sentinel.storage.db import ScanStore  # noqa: E402

A = "https://alfa.test"
B = "https://beta.test"
C = "https://gamma.test"
D = "https://delta.test"
XSS = "https://x.test/<script>alert(1)</script>"


def F(fid, severity="high", category="HTTP Headers", status="fail", evidence="evidencia-ficticia"):
    return {"id": fid, "module": "vuln_identification", "category": category, "severity": severity,
            "likelihood": "high", "status": status, "title": f"Problema {fid}", "finding": f"Detalle {fid}",
            "business_impact": "Impacto ficticio", "recommendation": f"Corregir {fid}",
            "evidence": evidence, "references": []}


@pytest.fixture
def store(tmp_path) -> ScanStore:
    return scan_store(tmp_path / "features.db")


@pytest.fixture
def client(store) -> TestClient:
    return owner_client(store)


def _csrf(client) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").text).group(1)


def _q(t: str) -> str:
    return quote(t, safe="")


def _seed_versions(store):
    """Tres versiones de A: un problema se soluciona, otro aparece y uno reaparece."""
    v1 = [F("hsts_missing", "medium"), F("csp_missing", "high"), F("cookie_insecure@s", "medium", "Cookies")]
    v2 = [F("hsts_missing", "medium"), F("csp_missing", "critical"), F("referrer_policy_missing", "low")]
    v3 = [F("hsts_missing", "medium"), F("cookie_insecure@s", "medium", "Cookies")]
    for i, (findings, score) in enumerate(((v1, 70), (v2, 55), (v3, 82))):
        store.record_scan(target=A, mode="passive", score=score, grade="C", findings=findings, artifacts={},
                          scanned_at=f"2026-12-0{i + 1}T10:00:00+00:00")


def _seed_sites(store, targets):
    for i, t in enumerate(targets):
        findings = [F("hsts_missing", "medium"), F(f"solo_{i}", ("critical", "high", "low", "medium")[i % 4])]
        store.record_scan(target=t, mode="passive", score=60 + i, grade="D", findings=findings, artifacts={},
                          scanned_at=f"2026-12-1{i}T10:00:00+00:00")


# -- historial y versiones -------------------------------------------------

def test_versions_are_kept_and_numbered(store):
    _seed_versions(store)
    versions = store.versions(A)
    assert [v["number"] for v in versions] == [1, 2, 3]
    assert versions[0]["is_baseline"] and not versions[-1]["is_baseline"]


def test_history_page_shows_versions_and_resolved_findings(client, store):
    _seed_versions(store)
    r = client.get(f"/objetivo/historial?target={_q(A)}")
    assert r.status_code == 200
    for n in (1, 2, 3):
        assert f"Versión {n}" in r.text
    assert "Solucionado" in r.text and "Reapareció" in r.text          # nunca se borran
    assert "Problema csp_missing" in r.text                               # solucionado, sigue visible
    assert 'class="evo"' in r.text                                        # gráfico con datos reales


def test_version_compare(client, store):
    _seed_versions(store)
    ids = [v["id"] for v in store.versions(A)]
    r = client.get(f"/objetivo/versiones?target={_q(A)}&desde={ids[0]}&hasta={ids[1]}")
    assert r.status_code == 200
    assert "Problema referrer_policy_missing" in r.text                  # nuevo
    assert "Empeoró" in r.text                                            # csp: alto → crítico
    same = client.get(f"/objetivo/versiones?target={_q(A)}&desde={ids[0]}&hasta={ids[0]}")
    assert same.status_code == 400


def test_version_compare_needs_two_versions(client, store):
    _seed_sites(store, [B])
    assert client.get(f"/objetivo/versiones?target={_q(B)}").status_code == 404


def test_old_version_view_and_foreign_version_is_404(client, store):
    _seed_versions(store)
    _seed_sites(store, [B])
    first = store.versions(A)[0]["id"]
    r = client.get(f"/objetivo?target={_q(A)}&version={first}")
    assert r.status_code == 200 and "Versión 1 de 3" in r.text
    other = store.versions(B)[0]["id"]
    assert client.get(f"/objetivo?target={_q(A)}&version={other}").status_code == 404


# -- prioridades -----------------------------------------------------------

def test_priorities_saved_with_csrf(client, store):
    _seed_versions(store)
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/prioridades", data={"csrf_token": _csrf(client), "p_cookies": "muy_alta", "p_cabeceras": "baja"})
    assert r.status_code == 303 and "aviso=guardado" in r.headers["location"]
    saved = store.get_priorities()["priorities"]
    assert saved["cookies"] == "muy_alta" and saved["cabeceras"] == "baja"
    page = client.get("/prioridades")
    assert 'value="muy_alta" checked' in page.text


def test_priorities_require_csrf_and_valid_levels(client, store):
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/prioridades", data={"p_cookies": "alta"})
    assert "aviso=error-seguridad" in r.headers["location"]
    assert store.get_priorities() is None
    bad = nav.post("/prioridades", data={"csrf_token": _csrf(client), "p_cookies": "urgente"})
    assert bad.status_code == 400 and store.get_priorities() is None


def test_priorities_reset(client, store):
    store.save_priorities(custom_score.default_priorities() | {"cookies": "alta"})
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    nav.post("/prioridades", data={"csrf_token": _csrf(client), "accion": "restablecer"})
    assert store.get_priorities()["priorities"] == custom_score.default_priorities()


def test_priority_snapshot_is_never_overwritten(store):
    _seed_versions(store)
    scan_id = store.versions(A)[0]["id"]
    first = custom_score.default_priorities() | {"cookies": "alta"}
    store.record_scan_priorities(scan_id, first)
    store.record_scan_priorities(scan_id, custom_score.default_priorities())
    assert store.scan_priorities(scan_id)["priorities"]["cookies"] == "alta"


def test_result_uses_snapshot_and_keeps_severity(client, store):
    _seed_versions(store)
    latest = store.versions(A)[-1]["id"]
    store.record_scan_priorities(latest, {k: "no_prioritaria" for k in custom_score.aspect_keys()})
    r = client.get(f"/objetivo?target={_q(A)}")
    assert "Prioridades registradas por este análisis" in r.text
    assert 'data-sev="medium"' in r.text                                   # severidad intacta


def test_preview_api(client, store):
    _seed_versions(store)
    r = client.get(f"/api/prioridades/vista-previa?target={_q(A)}&p_cookies=muy_alta")
    data = r.json()
    assert r.status_code == 200
    assert data["technical"] == custom_score.technical_score(store.latest_scan(A).findings)
    assert data["score"] <= data["technical"]                              # cookies pesa más → no mejora
    assert client.get(f"/api/prioridades/vista-previa?target={_q(A)}&p_cookies=x").status_code == 400
    assert client.get("/api/prioridades/vista-previa?target=https%3A%2F%2Fnada.test").status_code == 404


# -- comparador ------------------------------------------------------------

@pytest.mark.parametrize("n", [2, 3, 4])
def test_compare_result_with_n_sites(client, store, n):
    targets = [A, B, C, D][:n]
    _seed_sites(store, targets)
    r = client.get("/comparar/resultado?" + "&".join(f"objetivo={_q(t)}" for t in targets))
    assert r.status_code == 200
    for t in targets:
        assert t.split("//")[1] in r.text
    assert "Problema hsts_missing" in r.text and f"en {n} de {n} sitios" in r.text   # compartido
    assert "Problema solo_0" in r.text                                                # exclusivo
    assert r.text.count('class="site-card"') == n


def test_compare_needs_two_sites(client, store):
    _seed_sites(store, [A])
    assert client.get(f"/comparar/resultado?objetivo={_q(A)}").status_code == 404
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/comparar", data={"csrf_token": _csrf(client), "objetivo": [A]})
    assert r.status_code == 400 and "al menos dos sitios" in r.text


def test_compare_post_saved_sites_redirects(client, store):
    _seed_sites(store, [A, B, C])
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/comparar", data={"csrf_token": _csrf(client), "objetivo": [A, B, C]})
    assert r.status_code == 303 and r.headers["location"].startswith("/comparar/resultado?")
    assert r.headers["location"].count("objetivo=") == 3


def test_compare_post_requires_csrf(client, store):
    _seed_sites(store, [A, B])
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/comparar", data={"objetivo": [A, B]})
    assert "aviso=error-seguridad" in r.headers["location"]


def test_compare_new_urls_are_validated(client, store, monkeypatch):
    _seed_sites(store, [A])
    launched = []

    async def fake_run(app, job, *, authorization, record):  # sin red: solo registra
        launched.append((job.target, job.mode, authorization, record))
        job.status = "done"

    monkeypatch.setattr(webapp, "_run_job", fake_run)
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    csrf = _csrf(client)
    no_scheme = nav.post("/comparar", data={"csrf_token": csrf, "objetivo": [A], "nueva_url": ["beta.test"], "autorizacion": "1"})
    assert no_scheme.status_code == 400
    no_auth = nav.post("/comparar", data={"csrf_token": csrf, "objetivo": [A], "nueva_url": [B]})
    assert no_auth.status_code == 400 and "autorización" in no_auth.text
    ok = nav.post("/comparar", data={"csrf_token": csrf, "objetivo": [A], "nueva_url": [B], "autorizacion": "1"})
    assert ok.status_code == 303 and ok.headers["location"].startswith("/comparar/progreso/")
    assert launched == [(B, "passive", None, True)]                        # siempre pasivo y guardado
    progress = client.get(ok.headers["location"])
    assert progress.status_code == 200


def test_compare_too_many_sites(client, store):
    targets = [f"https://s{i}.test" for i in range(9)]
    _seed_sites(store, targets)
    nav = TestClient(client.app, follow_redirects=False, cookies=client.cookies)
    r = nav.post("/comparar", data={"csrf_token": _csrf(client), "objetivo": targets})
    assert r.status_code == 400


# -- informes --------------------------------------------------------------

def test_report_contains_real_data(client, store):
    _seed_versions(store)
    latest = store.latest_scan(A)
    r = client.get(f"/objetivo/informe?target={_q(A)}")
    assert r.status_code == 200
    assert "alfa.test" in r.text and "Informe ejecutivo" in r.text
    # La vista del objetivo recalcula la nota con la fórmula técnica sobre los hallazgos guardados.
    assert f">{custom_score.technical_score(latest.findings)}<small>/100" in r.text
    assert "Problema hsts_missing" in r.text and "Ley 21.719" in r.text
    assert "evidencia-ficticia" not in r.text                              # el ejecutivo no trae evidencias
    detailed = client.get(f"/objetivo/informe?target={_q(A)}&tipo=detallado&historial=1")
    assert "evidencia-ficticia" in detailed.text
    assert "Comparación con la versión anterior" in detailed.text
    assert "Configuración de prioridades utilizada" in detailed.text
    assert client.get(f"/objetivo/informe?target={_q(A)}&tipo=otro").status_code == 422


def test_pdf_download(client, store):
    _seed_versions(store)
    r = client.get(f"/objetivo/informe.pdf?target={_q(A)}")
    if pdf_available():
        assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    else:
        assert r.status_code == 503 and "Guardar como PDF" in r.text


# -- ayuda -----------------------------------------------------------------

def test_help_center_sections_and_anchors(client):
    r = client.get("/ayuda")
    assert r.status_code == 200
    for anchor in ("primeros-pasos", "glosario", "termino-hsts", "termino-csp", "guia-comparador", "guia-prioridades"):
        assert f'id="{anchor}"' in r.text
    assert 'id="sentinel-glossary"' in r.text


# -- seguridad de presentación -----------------------------------------------

def test_new_pages_escape_target(client, store):
    _seed_sites(store, [XSS, B])
    store.record_scan(target=XSS, mode="passive", score=50, grade="F", findings=[F("hsts_missing", "medium")],
                      artifacts={}, scanned_at="2026-12-20T10:00:00+00:00")
    pages = [
        f"/comparar/resultado?objetivo={_q(XSS)}&objetivo={_q(B)}",
        f"/objetivo/historial?target={_q(XSS)}",
        f"/objetivo/versiones?target={_q(XSS)}",
        f"/objetivo/informe?target={_q(XSS)}",
        "/comparar",
        f"/prioridades?vista={_q(XSS)}",
    ]
    for p in pages:
        r = client.get(p)
        assert r.status_code == 200, p
        assert "<script>alert(1)" not in r.text, p
