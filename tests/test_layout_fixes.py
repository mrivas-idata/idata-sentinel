"""Recomendaciones completas, prioridad legible y prioridades por bloques.
Solo datos ficticios y bases temporales."""
from __future__ import annotations

import html as _html
import re
import warnings
from urllib.parse import quote

import pytest

warnings.filterwarnings("ignore", category=DeprecationWarning)

from fastapi.testclient import TestClient  # noqa: E402

from idata_sentinel.interfaces.webapp import create_app  # noqa: E402
from tests.auth_helpers import scan_store, owner_client  # noqa: E402
from idata_sentinel.scoring import custom_score  # noqa: E402
from idata_sentinel.storage.db import ScanStore  # noqa: E402

A, B = "https://alfa.test", "https://beta.test"
LONG = ("Configurar HSTS max-age >= 31536000; includeSubDomains; preload solo tras verificar que todos los "
        "subdominios responden por HTTPS con certificados válidos y que la precarga es compatible con el sitio.")


def F(fid, severity="high", category="HTTP Headers", rec="Corregir"):
    return {"id": fid, "module": "vuln_identification", "category": category, "severity": severity,
            "likelihood": "high", "status": "fail", "title": f"Problema {fid}", "finding": "Detalle ficticio",
            "business_impact": "Impacto ficticio", "recommendation": rec, "evidence": "", "references": []}


@pytest.fixture
def store(tmp_path) -> ScanStore:
    s = scan_store(tmp_path / "layout.db")
    s.record_scan(target=A, mode="passive", score=60, grade="D", artifacts={},
                  findings=[F("hsts_short", rec=LONG), F("csp_missing", "medium")], scanned_at="2026-12-01T10:00:00+00:00")
    s.record_scan(target=B, mode="passive", score=70, grade="C", artifacts={},
                  findings=[F("csp_missing", "medium")], scanned_at="2026-12-02T10:00:00+00:00")
    return s


@pytest.fixture
def client(store) -> TestClient:
    return owner_client(store)


def test_long_recommendation_is_complete_and_expandable(client):
    r = client.get(f"/comparar/resultado?objetivo={quote(A, safe='')}&objetivo={quote(B, safe='')}")
    assert r.status_code == 200
    text = _html.unescape(r.text)
    assert "fix-first-rec is-clamped" in r.text                   # resumen en 2 líneas…
    assert "Ver recomendación técnica completa" in r.text         # …con acceso al texto completo
    assert text.count(LONG) >= 2                                    # nunca se recorta el contenido real
    assert "Recomendación:" in r.text


def test_priority_in_finding_is_information_with_clear_link(client):
    page = client.get(f"/objetivo?target={quote(A, safe='')}").text
    assert 'class="weigh-prio"' in page and 'class="prio-text"' in page
    assert re.search(r'href="/prioridades\?vista=[^"]+#aspecto-[a-z_]+"', page)
    assert "Cambiar prioridad" in page


def test_priorities_page_blocks_and_real_multipliers(client):
    page = client.get("/prioridades").text
    for title in ("Qué es la puntuación personalizada", "Cómo funcionan las prioridades",
                  "Tus prioridades por aspecto", "Resultado"):
        assert title in page
    keys = custom_score.aspect_keys()
    assert page.count('class="prio-card"') == len(keys)           # ninguna categoría se elimina
    for k in keys:
        assert f'id="aspecto-{k}"' in page and f'name="p_{k}"' in page
    for _, label, factor in custom_score.PRIORITY_LEVELS:        # multiplicadores leídos de la lógica real
        assert f"×{('%g' % factor).replace('.', ',')}" in page
    assert 'value="media" checked' in page


def test_saving_from_cards_still_works(client, store):
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").text).group(1)
    data = {"csrf_token": csrf} | {f"p_{k}": "media" for k in custom_score.aspect_keys()} | {"p_cookies": "alta"}
    r = TestClient(client.app, follow_redirects=False, cookies=client.cookies).post("/prioridades", data=data)
    assert r.status_code == 303
    assert store.get_priorities()["priorities"]["cookies"] == "alta"


def test_help_aspects_are_compact_and_complete(client):
    page = client.get("/ayuda").text
    assert page.count('class="aspect-card"') == len(custom_score.aspect_keys())
    assert "Influencia estándar" in page
