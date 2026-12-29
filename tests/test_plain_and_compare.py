"""Lenguaje sencillo, comparación explicada y resumen de evidencias.

Comprueban que la presentación nueva no altera datos: la severidad y los textos
originales se conservan, la comparación solo usa diferencias reales y los
valores de cookies nunca se muestran en el resumen.
"""
from idata_sentinel.docs.learning import plain_language_for
from idata_sentinel.interfaces import insights


def test_plain_language_exact_and_prefix():
    csp = plain_language_for("csp_missing")
    assert csp and csp["tech"].startswith("Content-Security-Policy") and csp["title"] and csp["why"]
    assert plain_language_for("powered_by_disclosure_php")["tech"] == "Cabecera X-Powered-By"
    assert plain_language_for("control_inexistente") is None


def test_plain_language_covers_requested_examples():
    for bid in ("csp_missing", "coop_missing", "hsts_weak", "sri_missing", "spf_softfail",
                "dmarc_rua_default_provider", "mta_sts_missing", "csp_report_only_not_enforced", "corp_missing"):
        entry = plain_language_for(bid)
        assert entry and all(entry[k] for k in ("title", "what", "why", "tech")), bid


def _site(target, technical, aspects, groups=(), counts=None, total=None):
    counts = counts or {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    return {"target": target, "technical": technical, "grade": "A" if technical >= 90 else "C",
            "counts": counts, "total": total if total is not None else sum(counts.values()),
            "aspects": aspects, "groups": list(groups)}


def _aspect(score, findings=0, evaluated=True):
    return {"evaluated": evaluated, "score": score if evaluated else None, "findings": findings}


ASPECTS = [{"key": "cookies", "label": "Cookies del sitio"}, {"key": "correo", "label": "Correo y DNS"}]


def test_comparison_split_leadership_is_not_absolute():
    a = _site("https://a.test", 85, {"cookies": _aspect(95), "correo": _aspect(60, 3)}, total=3)
    b = _site("https://b.test", 72, {"cookies": _aspect(70, 2), "correo": _aspect(95)}, total=2)
    ex = insights.explain_comparison([a, b], {0: [], 1: []}, ASPECTS)
    assert "a.test obtiene los mejores resultados" in ex["lead"]
    assert "Ningún sitio es mejor en todos los aspectos" in ex["verdict"]
    assert ex["per_site"][0]["advantages"] == ["Cookies del sitio"]
    assert ex["per_site"][1]["advantages"] == ["Correo y DNS"]
    assert "Ninguno está libre de problemas" in ex["verdict"]


def test_comparison_small_gap_is_similar():
    a = _site("https://a.test", 84, {"cookies": _aspect(90), "correo": _aspect(90)})
    b = _site("https://b.test", 80, {"cookies": _aspect(86), "correo": _aspect(88)})
    ex = insights.explain_comparison([a, b], {0: [], 1: []}, ASPECTS)
    assert ex["lead"].startswith("Los resultados son similares")
    assert not any(r["relevant"] for r in ex["rows"])


def test_comparison_does_not_rank_unevaluated_aspects():
    a = _site("https://a.test", 97, {"cookies": _aspect(None, evaluated=False), "correo": _aspect(97)})
    b = _site("https://b.test", 60, {"cookies": _aspect(50, 4), "correo": _aspect(70, 2)})
    ex = insights.explain_comparison([a, b], {0: [], 1: []}, ASPECTS)
    cookies = next(r for r in ex["rows"] if r["key"] == "cookies")
    assert cookies["compared"] == 1 and not cookies["relevant"]
    assert all(c["rank"] == "" for c in cookies["cells"])
    assert any("no se evaluaron cookies del sitio" in p for p in ex["points"])


def test_evidence_overview_masks_cookie_values_and_keeps_raw():
    raw = ("server: nginx; strict-transport-security: max-age=300; "
           "set-cookie: sesion=SECRETO123; Path=/; HttpOnly")
    findings = [
        {"id": "hsts_weak", "category": "HTTP Headers", "status": "fail", "title": "HSTS", "evidence": raw},
    ]
    ov = insights.evidence_overview(findings)
    cookies = next(g for g in ov["groups"] if g["key"] == "cookies")
    assert all("SECRETO123" not in it["value"] for it in cookies["items"])
    assert ov["raw"] == raw                     # el original se conserva intacto
    conn = next(g for g in ov["groups"] if g["key"] == "conn")
    hsts = next(it for it in conn["items"] if it["label"] == "strict-transport-security")
    assert hsts["tone"] == "warn"               # hay un hallazgo abierto: no se marca como correcto
    policy = next(g for g in ov["groups"] if g["key"] == "policy")
    assert any(it["value"] == "No enviada" for it in policy["items"])
