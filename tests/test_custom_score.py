"""Puntuación personalizada: independiente, documentada y verificable.

Garantías que se comprueban:
- con todas las prioridades en «Media» es idéntica a la técnica;
- subir la prioridad de un aspecto con hallazgos nunca mejora la nota (y bajarla nunca la empeora);
- la técnica y la severidad de los hallazgos no cambian;
- las prioridades se validan (un nivel desconocido es un error).
"""
from __future__ import annotations

import copy
import itertools

from idata_sentinel.scoring import custom_score
from idata_sentinel.scoring.risk_engine import calculate


def F(fid, severity="high", category="HTTP Headers", status="fail", likelihood="high", module="vuln_identification"):
    return {"id": fid, "module": module, "category": category, "severity": severity, "likelihood": likelihood,
            "status": status, "title": fid, "finding": "", "business_impact": "", "recommendation": "",
            "evidence": "", "references": []}


SETS = [
    [],
    [F("a", "low")],
    [F("hsts_missing", "medium"), F("csp_missing", "high"), F("ok", "info", status="pass")],
    [F("cert_expired", "critical", "TLS/SSL"), F("cookie_insecure@s", "medium", "Cookies"),
     F("trackers_without_consent", "high", "Consentimiento", module="data_privacy")],
    [F(f"x{i}", sev, cat, likelihood=lk) for i, (sev, cat, lk) in enumerate(itertools.product(
        ("critical", "high", "medium", "low"), ("Cookies", "HTTP Headers", "DNS y Correo"), ("high", "low")))],
]


def _modules(findings):
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f["module"], []).append(f)
    return out


def test_all_media_equals_technical_formula():
    for findings in SETS:
        expected = calculate(_modules(findings)).score
        result = custom_score.personalized(findings, custom_score.default_priorities())
        assert result.technical == expected
        assert result.score == expected
        assert result.all_default


def test_technical_score_matches_risk_engine():
    for findings in SETS:
        assert custom_score.technical_score(findings) == calculate(_modules(findings)).score


def test_raising_priority_never_improves_and_lowering_never_worsens():
    findings = SETS[3]
    levels = [k for k, _, _ in custom_score.PRIORITY_LEVELS]  # de mayor a menor factor
    for aspect in {custom_score.aspect_of(f) for f in findings}:
        scores = []
        for level in levels:
            p = custom_score.default_priorities() | {aspect: level}
            scores.append(custom_score.personalized(findings, p).score)
        numeric = [s for s in scores if s is not None]
        assert numeric == sorted(numeric), (aspect, scores)


def test_priorities_do_not_touch_findings_or_technical():
    findings = SETS[3]
    before = copy.deepcopy(findings)
    p = {k: "muy_alta" for k in custom_score.aspect_keys()}
    result = custom_score.personalized(findings, p)
    assert findings == before
    assert result.technical == calculate(_modules(findings)).score


def test_all_no_priority_gives_no_personal_score():
    findings = SETS[2]
    p = {k: "no_prioritaria" for k in custom_score.aspect_keys()}
    result = custom_score.personalized(findings, p)
    assert result.score is None and result.grade is None
    assert result.technical == calculate(_modules(findings)).score


def test_validate_priorities():
    values, errors = custom_score.validate_priorities({"cookies": "alta"})
    assert errors == []
    assert values["cookies"] == "alta"
    assert all(values[k] == "media" for k in custom_score.aspect_keys() if k != "cookies")

    _, errors = custom_score.validate_priorities({"cookies": "urgentisima"})
    assert errors

    values, _ = custom_score.validate_priorities({"no_existe": "alta"})
    assert "no_existe" not in values


def test_aspects_cover_every_finding():
    keys = set(custom_score.aspect_keys())
    for f in SETS[4] + SETS[3]:
        assert custom_score.aspect_of(f) in keys


def test_gain_if_fixed_is_technical_without_those_findings():
    findings = SETS[3]
    after = custom_score.gain_if_fixed(findings, {"cert_expired"})
    assert after == custom_score.technical_score([f for f in findings if f["id"] != "cert_expired"])
    assert after >= custom_score.technical_score(findings)
