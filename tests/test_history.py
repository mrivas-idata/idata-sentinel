"""Historial completo de inspecciones: versiones, comparación de 2+ versiones,
seguimiento por hallazgo y trazabilidad. Solo datos ficticios y bases temporales."""
from __future__ import annotations

import re
import warnings
from urllib.parse import quote

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from fastapi.testclient import TestClient  # noqa: E402

from idata_sentinel.interfaces import insights  # noqa: E402
from idata_sentinel.interfaces.webapp import create_app  # noqa: E402
from tests.auth_helpers import scan_store, owner_client  # noqa: E402
from idata_sentinel.scoring import custom_score  # noqa: E402
from idata_sentinel.storage.db import ScanStore  # noqa: E402

A = "https://alfa.test"
B = "https://beta.test"


def F(fid, severity="high", category="HTTP Headers", status="fail", module="vuln_identification",
      evidence="evidencia-ficticia", confidence="confirmed"):
    return {"id": fid, "module": module, "category": category, "severity": severity, "likelihood": "high",
            "status": status, "title": f"Problema {fid}", "finding": f"Detalle {fid}",
            "business_impact": "Impacto ficticio", "recommendation": f"Corregir {fid}",
            "evidence": evidence, "references": [], "confidence": confidence}


@pytest.fixture
def store(tmp_path) -> ScanStore:
    return scan_store(tmp_path / "history.db")


@pytest.fixture
def client(store) -> TestClient:
    return owner_client(store)


def _q(t: str) -> str:
    return quote(t, safe="")


def _record(store, findings, score, day, mode="passive", target=A):
    store.record_scan(target=target, mode=mode, score=score, grade="C", findings=findings, artifacts={},
                      scanned_at=f"2026-11-{day:02d}T10:00:00+00:00")


def _seed_three(store):
    _record(store, [F("hsts_missing", "medium"), F("csp_missing"), F("cookie_insecure@s", "medium", "Cookies")], 70, 1)
    _record(store, [F("hsts_missing", "medium"), F("csp_missing", "critical"), F("referrer_policy_missing", "low")], 55, 2)
    _record(store, [F("hsts_missing", "medium"), F("cookie_insecure@s", "medium", "Cookies")], 82, 3)


def _rows(html: str) -> list[int]:
    return [int(n) for n in re.findall(r'<span class="cell-main">Versión (\d+)</span>', html)]


# -- historial completo ------------------------------------------------------

def test_history_lists_every_inspection_and_can_invert_order(client, store):
    for day in range(1, 16):                                   # 15 inspecciones: ninguna se recorta
        _record(store, [F("hsts_missing", "medium")], 50 + day, day)
    page = client.get(f"/objetivo/historial?target={_q(A)}")
    assert page.status_code == 200
    assert _rows(page.text) == list(range(1, 16))              # de la más antigua a la más reciente
    desc = client.get(f"/objetivo/historial?target={_q(A)}&orden=desc")
    assert _rows(desc.text) == list(range(15, 0, -1))
    assert client.get(f"/objetivo/historial?target={_q(A)}&orden=otro").status_code == 422


def test_each_version_opens_its_own_results(client, store):
    _seed_three(store)
    page = client.get(f"/objetivo/historial?target={_q(A)}").text
    for n, v in enumerate(store.versions(A), start=1):
        assert f"&version={v['id']}\"" in page
        r = client.get(f"/objetivo?target={_q(A)}&version={v['id']}")
        assert r.status_code == 200 and f"Versión {n} de 3" in r.text


def test_new_inspection_never_overwrites_previous(store):
    _seed_three(store)
    before = {v["id"]: (store.get_scan(v["id"]).score, len(store.get_scan(v["id"]).findings)) for v in store.versions(A)}
    _record(store, [], 100, 4)
    after = {v["id"]: (store.get_scan(v["id"]).score, len(store.get_scan(v["id"]).findings)) for v in store.versions(A)}
    assert len(after) == 4
    assert all(after[i] == before[i] for i in before)


def test_historical_scores_ignore_current_priorities(client, store):
    _seed_three(store)
    chips = lambda html: re.findall(r'class="grade-chip"[^>]*>(\d+) ·', html)  # noqa: E731
    before = chips(client.get(f"/objetivo/historial?target={_q(A)}").text)
    store.save_priorities({k: "muy_alta" for k in custom_score.aspect_keys()})
    after = chips(client.get(f"/objetivo/historial?target={_q(A)}").text)
    assert before == after and "70" in before and "55" in before and "82" in before


def test_single_inspection_shows_clear_message_without_inventing(client, store):
    _record(store, [F("hsts_missing", "medium")], 60, 1)
    r = client.get(f"/objetivo/historial?target={_q(A)}")
    assert r.status_code == 200
    assert "Todavía no hay inspecciones anteriores" in r.text
    assert _rows(r.text) == [1]
    assert 'name="v"' not in r.text                            # sin selector de comparación falso


def test_timeline_has_a_selectable_panel_per_version(client, store):
    _seed_three(store)
    html = client.get(f"/objetivo/historial?target={_q(A)}").text
    ids = [v["id"] for v in store.versions(A)]
    for i in ids:
        assert f'data-vt-panel="{i}"' in html and f'data-vt-select="{i}"' in html
    last = re.search(rf'data-vt-panel="{ids[-1]}"[^>]*>', html).group(0)
    first = re.search(rf'data-vt-panel="{ids[0]}"[^>]*>', html).group(0)
    assert "hidden" not in last and "hidden" in first          # por defecto, la última


def test_track_filters_and_detail_rows(client, store):
    _seed_three(store)
    html = client.get(f"/objetivo/historial?target={_q(A)}").text
    assert 'data-track-filter="solucionado"' in html and 'data-track-filter="reaparecido"' in html
    assert html.count("data-track-toggle=") == html.count("data-track-detail=") >= 4
    assert "Primera detección" in html and "Evidencia por inspección" in html


def test_target_page_shows_recent_changes_and_history(client, store):
    _seed_three(store)
    ids = [v["id"] for v in store.versions(A)]
    latest = client.get(f"/objetivo?target={_q(A)}").text
    assert 'id="historial"' in latest and "Cambios recientes" in latest
    assert f"desde={ids[1]}&hasta={ids[2]}" in latest             # compara con la versión anterior real
    first = client.get(f"/objetivo?target={_q(A)}&version={ids[0]}").text
    assert "primera inspección registrada" in first               # sin datos anteriores inventados


# -- seguimiento por hallazgo --------------------------------------------------

def test_finding_timeline_segments_and_severity_changes(store):
    _seed_three(store)
    versions = store.versions(A)
    records = [store.get_scan(v["id"]) for v in versions]
    rows = {r["id"]: r for r in insights.finding_timeline(records, versions)}
    cookie = rows["cookie_insecure@s"]
    assert cookie["status"] == "reaparecido" and cookie["segments"] == [(1, 1), (3, 3)]
    assert cookie["first_seen"] == 1 and cookie["last_seen"] == 3 and cookie["appearances"] == 2
    csp = rows["csp_missing"]
    assert csp["status"] == "solucionado" and csp["resolved_at"] == 3   # mismo módulo y modo: confirmado
    assert csp["severity_changes"] == [{"version": 2, "before": "high", "after": "critical"}]
    assert [d["severity"] for d in csp["detail"]] == ["high", "critical", None]


# -- solucionado vs. no observado --------------------------------------------

def test_missing_finding_is_not_observed_when_scan_was_blocked(store):
    _record(store, [F("csp_missing")], 60, 1)
    _record(store, [F("scan_blocked_by_interstitial", "info", status="warning")], 90, 2)
    old, new = (store.get_scan(v["id"]) for v in store.versions(A))
    cmp = insights.compare_versions(old, new)
    assert cmp["resolved"] == [] and len(cmp["not_observed"]) == 1 and cmp["blocked"]
    assert "anti-bot" in cmp["not_observed"][0]["reason"]


@pytest.mark.parametrize("second", [
    dict(findings=[F("hsts_missing", "medium")], mode="active"),                            # otro tipo de análisis
    dict(findings=[F("dns_x", "low", "DNS y Correo", module="asset_inventory")], mode="passive"),  # módulo ausente
    dict(findings=[F("hsts_missing", "medium"), F("hdr_err", "info", confidence="unverified")], mode="passive"),
])
def test_missing_finding_needs_verification(store, second):
    _record(store, [F("csp_missing"), F("hsts_missing", "medium")], 60, 1)
    _record(store, second["findings"], 70, 2, mode=second["mode"])
    old, new = (store.get_scan(v["id"]) for v in store.versions(A))
    cmp = insights.compare_versions(old, new)
    assert all(f["id"] != "csp_missing" for f in cmp["resolved"])
    assert any(f["id"] == "csp_missing" for f in cmp["not_observed"])


def test_missing_finding_is_solved_when_control_ran_again(store):
    _record(store, [F("csp_missing"), F("hsts_missing", "medium")], 60, 1)
    _record(store, [F("hsts_missing", "medium")], 70, 2)
    old, new = (store.get_scan(v["id"]) for v in store.versions(A))
    cmp = insights.compare_versions(old, new)
    assert [f["id"] for f in cmp["resolved"]] == ["csp_missing"] and not cmp["not_observed"]


# -- estado y configuración --------------------------------------------------

def test_inspection_status(store):
    _record(store, [F("scan_blocked_by_interstitial", "info", status="warning")], 0, 1)
    _record(store, [F("x", confidence="unverified")], 50, 2)
    _record(store, [F("y")], 50, 3)
    keys = [insights.inspection_status(store.get_scan(v["id"]))["key"] for v in store.versions(A)]
    assert keys == ["bloqueada", "parcial", "completa"]


def test_config_changes_compare_only_recorded_data(store):
    ev1 = "server: nginx; strict-transport-security: max-age=300; set-cookie: sid=FICTICIO1; Secure"
    ev2 = ("server: nginx; strict-transport-security: max-age=31536000; "
           "content-security-policy: default-src 'self'; set-cookie: sid=FICTICIO2; Secure")
    _record(store, [F("hsts_short", "medium", evidence=ev1)], 60, 1)
    _record(store, [F("hsts_ok", "info", status="pass", evidence=ev2), F("dns_spf", "low", "DNS y Correo", module="asset_inventory")], 75, 2)
    old, new = (store.get_scan(v["id"]) for v in store.versions(A))
    groups = {g["key"]: g for g in insights.config_changes(old, new)}
    h = groups["headers"]
    assert h["comparable"] and h["added"] == ["content-security-policy"]
    assert h["changed"] == [{"name": "strict-transport-security", "before": "max-age=300", "after": "max-age=31536000"}]
    assert "FICTICIO" not in str(groups)                       # nunca se expone el valor de una cookie
    assert groups["cookies"]["comparable"] and groups["cookies"]["note"] == "Sin cambios."
    assert not groups["dns"]["comparable"]                     # solo una inspección registró DNS


# -- comparación de 2 o más versiones ---------------------------------------

def test_compare_multiple_selected_versions(client, store):
    _seed_three(store)
    ids = [v["id"] for v in store.versions(A)]
    r = client.get(f"/objetivo/versiones?target={_q(A)}&v={ids[2]}&v={ids[0]}&v={ids[1]}")
    assert r.status_code == 200
    assert "Versión 1 → versión 3" in r.text and "Tramo a tramo" in r.text
    assert "v1 → v2" in r.text and "v2 → v3" in r.text
    for sym in (">+<", ">✓<", ">=<", ">↑<", ">↓<"):
        assert sym in r.text


def test_compare_selection_rejects_single_or_foreign_versions(client, store):
    _seed_three(store)
    _record(store, [F("x")], 50, 9, target=B)
    _record(store, [F("x")], 51, 10, target=B)
    ids = [v["id"] for v in store.versions(A)]
    foreign = store.versions(B)[0]["id"]
    assert client.get(f"/objetivo/versiones?target={_q(A)}&v={ids[0]}").status_code == 400
    assert client.get(f"/objetivo/versiones?target={_q(A)}&v={ids[0]}&v={foreign}").status_code == 400


def test_compare_page_shows_not_observed_and_config(client, store):
    _record(store, [F("csp_missing"), F("hsts_missing", "medium")], 60, 1)
    _record(store, [F("hsts_missing", "medium")], 70, 2, mode="active")
    ids = [v["id"] for v in store.versions(A)]
    r = client.get(f"/objetivo/versiones?target={_q(A)}&desde={ids[0]}&hasta={ids[1]}")
    assert r.status_code == 200
    assert "No observados (pendiente de verificación)" in r.text
    assert "no usaron el mismo alcance" in r.text
    assert "Configuración" in r.text
