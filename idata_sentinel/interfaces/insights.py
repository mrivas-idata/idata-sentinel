"""Cálculos de presentación para resultados, historial y comparador.

Funciones puras sobre registros ya guardados: no hacen peticiones de red ni
escriben en la base. Todo valor que muestran sale de los hallazgos almacenados;
cuando un dato no existe se informa como «No evaluado», nunca se rellena.
"""
from __future__ import annotations

from datetime import datetime

from idata_sentinel.modules.data_privacy.compliance import base_id
from idata_sentinel.modules.monitoring.diff import diff_assets, diff_findings
from idata_sentinel.reporting.charts import SEVERITY_ORDER
from idata_sentinel.scoring.custom_score import (
    aspect_label,
    aspect_of,
    aspects,
    gain_if_fixed,
    personalized,
    technical_score,
)
from idata_sentinel.scoring.risk_engine import SECURITY, calculate, modules_for_domain
from idata_sentinel.storage.db import ScanRecord

ACTIONABLE = ("fail", "warning")
_SEV_RANK = {k: i for i, k in enumerate(SEVERITY_ORDER)}


def group_by_module(findings: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for f in findings:
        grouped.setdefault(f.get("module", "desconocido"), []).append(f)
    return grouped


def scan_payload(record: ScanRecord) -> dict:
    """Misma forma que arma la vista del objetivo (`/objetivo`)."""
    return {
        "target": record.target, "mode": record.mode,
        "modules": group_by_module(record.findings), "artifacts": record.artifacts,
    }


def security_findings(record: ScanRecord) -> list[dict]:
    """Hallazgos del eje que produce la puntuación técnica mostrada en el informe."""
    modules = modules_for_domain(scan_payload(record), SECURITY)
    return [f for group in modules.values() for f in group]


def risk_of(record: ScanRecord) -> dict:
    return calculate(modules_for_domain(scan_payload(record), SECURITY)).to_dict()


def actionable(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f.get("status") in ACTIONABLE
            and not f.get("id", "").startswith("scan_blocked_by_interstitial")]


def severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in actionable(findings):
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


# ---------------------------------------------------------------------------
# Puntuación explicada
# ---------------------------------------------------------------------------

def score_insights(findings: list[dict], groups: list[dict], priorities: dict | None) -> dict:
    """Qué influye en la nota y qué corregir primero.

    `groups`: grupos de hallazgos accionables ya ordenados por severidad (los
    mismos que muestra la lista de hallazgos del informe).
    """
    p = personalized(findings, priorities)
    fix_first = []
    for g in groups[:5]:
        ids = {f["id"] for f in g["items"]}
        after = gain_if_fixed(findings, ids)
        fix_first.append({
            "anchor": g["anchor"], "title": (g.get("plain") or {}).get("title") or g["title"], "severity": g["severity"],
            "count": g["count"], "aspect": aspect_label(aspect_of(g["items"][0])),
            "after": after, "gain": after - p.technical,
        })
    top3_ids = {f["id"] for g in groups[:3] for f in g["items"]}
    lost = [a for a in p.breakdown if a.technical_points > 0]
    total_lost = sum(a.technical_points for a in lost) or 1
    return {
        "personal": p,
        "fix_first": fix_first,
        "fix_top3_after": gain_if_fixed(findings, top3_ids) if groups else p.technical,
        "aspect_bars": [
            {"key": a.key, "label": a.label, "points": a.technical_points, "custom": a.custom_points,
             "findings": a.findings, "level": a.level, "level_label": a.level_label,
             "pct": round(a.technical_points * 100 / total_lost)}
            for a in sorted(lost, key=lambda a: -a.technical_points)
        ],
        "penalty_total": round(sum(a.technical_points for a in lost), 1),
    }


# ---------------------------------------------------------------------------
# Historial y versiones
# ---------------------------------------------------------------------------

def _blocked(record: ScanRecord) -> bool:
    return any(f.get("id", "").startswith("scan_blocked_by_interstitial") for f in record.findings)


def _not_observed_reason(f: dict, older: ScanRecord, newer: ScanRecord) -> str | None:
    """Por qué un hallazgo que ya no aparece NO puede darse por solucionado.

    Devuelve None cuando el control que lo produjo se ejecutó en la versión nueva
    en condiciones equivalentes: solo entonces se afirma «solucionado».
    """
    if _blocked(newer):
        return "El análisis nuevo fue bloqueado por una protección anti-bot: no se pudo observar el sitio."
    if older.mode != newer.mode:
        return "Las inspecciones usaron tipos de análisis distintos; el control pudo no ejecutarse."
    module, category = f.get("module"), f.get("category")
    if module and module not in {g.get("module") for g in newer.findings}:
        return "El módulo que detectó este problema no se ejecutó en la inspección nueva."
    if any(g.get("category") == category and g.get("confidence") == "unverified" for g in newer.findings):
        return "En la inspección nueva este control no pudo completarse («No evaluable»)."
    return None


def compare_versions(older: ScanRecord, newer: ScanRecord) -> dict:
    """Cambios entre dos versiones guardadas del mismo objetivo.

    Un problema que deja de aparecer solo se clasifica como «solucionado» si el
    control que lo detectó se ejecutó en la versión nueva con el mismo alcance;
    si no, queda como «no observado (pendiente de verificación)».
    """
    d = diff_findings(older.findings, newer.findings)
    resolved, not_observed = [], []
    for f in d.resolved:
        reason = _not_observed_reason(f, older, newer)
        if reason:
            not_observed.append({**f, "reason": reason})
        else:
            resolved.append(f)
    # Puntuación tal como se registró en cada versión: el historial no se recalcula.
    old_risk = {"score": older.score, "grade": older.grade}
    new_risk = {"score": newer.score, "grade": newer.grade}
    old_counts, new_counts = severity_counts(older.findings), severity_counts(newer.findings)
    assets = diff_assets(older.surface_map(), newer.surface_map())
    old_modules = {f.get("module") for f in older.findings}
    new_modules = {f.get("module") for f in newer.findings}
    return {
        "older": {"id": older.id, "scanned_at": older.scanned_at, "score": old_risk["score"],
                  "grade": old_risk["grade"], "counts": old_counts, "total": sum(old_counts.values()),
                  "mode": older.mode},
        "newer": {"id": newer.id, "scanned_at": newer.scanned_at, "score": new_risk["score"],
                  "grade": new_risk["grade"], "counts": new_counts, "total": sum(new_counts.values()),
                  "mode": newer.mode},
        "score_delta": new_risk["score"] - old_risk["score"],
        "new": d.new,
        "resolved": resolved,
        "not_observed": not_observed,
        "persisting": d.unchanged,
        "config": config_changes(older, newer),
        "blocked": _blocked(older) or _blocked(newer),
        "worsened": [c for c in d.severity_changes if c.worsened],
        "improved": [c for c in d.severity_changes if not c.worsened],
        "assets": assets.to_dict() if assets.has_changes else None,
        "same_scope": old_modules == new_modules and older.mode == newer.mode,
        "modules_only_old": sorted(m for m in old_modules - new_modules if m),
        "modules_only_new": sorted(m for m in new_modules - old_modules if m),
        # Título en lenguaje claro por id; el título técnico se sigue mostrando junto a él.
        "plain": {f["id"]: plain_for_title(f) for f in [*older.findings, *newer.findings] if f.get("id")},
    }


def finding_timeline(records: list[ScanRecord], versions: list[dict]) -> list[dict]:
    """Seguimiento de cada hallazgo a través de las versiones.

    `records` y `versions` en el mismo orden cronológico. Los hallazgos ya
    solucionados se conservan: su historial es parte de la evidencia.
    """
    number_of = {v["id"]: v["number"] for v in versions}
    states: dict[str, list[dict | None]] = {}
    titles: dict[str, dict] = {}
    for idx, rec in enumerate(records):
        present = {f["id"]: f for f in actionable(rec.findings)}
        for fid, f in present.items():
            states.setdefault(fid, [None] * len(records))
            titles[fid] = f
        for fid in states:
            if fid in present:
                states[fid][idx] = present[fid]

    from idata_sentinel.docs.learning import plain_language_for  # noqa: PLC0415

    rows = []
    for fid, cells in states.items():
        seen = [i for i, c in enumerate(cells) if c]
        first, last = seen[0], seen[-1]
        gaps = any(cells[i] is None for i in range(first, last + 1))
        current = cells[-1] is not None
        severities = [c["severity"] for c in cells if c]
        status = "activo" if current else "solucionado"
        if current and gaps:
            status = "reaparecido"
        resolved_at = None
        latest = cells[last]
        reason = None
        if not current:
            resolved_at = number_of.get(records[last + 1].id) if last + 1 < len(records) else None
            # Solo se afirma «solucionado» si el control se ejecutó después en condiciones equivalentes.
            reason = _not_observed_reason(latest, records[last], records[last + 1])
            if reason:
                status = "no_observado"
        # Tramos de aparición: un problema que desaparece y vuelve abre un tramo nuevo.
        segments, start = [], None
        for i, c in enumerate(cells + [None]):
            if c and start is None:
                start = i
            elif not c and start is not None:
                segments.append((number_of.get(records[start].id), number_of.get(records[i - 1].id)))
                start = None
        sev_changes, prev_sev = [], None
        for i, c in enumerate(cells):
            if not c:
                continue
            if prev_sev and prev_sev != c["severity"]:
                sev_changes.append({"version": number_of.get(records[i].id), "before": prev_sev, "after": c["severity"]})
            prev_sev = c["severity"]
        plain = plain_language_for(base_id(fid))
        rows.append({
            "id": fid, "base_id": base_id(fid), "title": latest["title"],
            "plain_title": (plain or {}).get("title") or latest["title"], "severity": latest["severity"],
            "category": latest.get("category", ""), "aspect": aspect_label(aspect_of(latest)),
            "cells": [c["severity"] if c else None for c in cells],
            "detail": [
                {"version": number_of.get(records[i].id), "scan_id": records[i].id,
                 "date": records[i].scanned_at[:16].replace("T", " "),
                 "severity": c["severity"], "status": c.get("status"), "finding": c.get("finding", ""),
                 "evidence": c.get("evidence", "")} if c else
                {"version": number_of.get(records[i].id), "scan_id": records[i].id,
                 "date": records[i].scanned_at[:16].replace("T", " "), "severity": None}
                for i, c in enumerate(cells)
            ],
            "first_seen": number_of.get(records[first].id),
            "last_seen": number_of.get(records[last].id),
            "appearances": len(seen), "segments": segments,
            "resolved_at": resolved_at, "status": status, "not_observed_reason": reason,
            "severity_changed": len(set(severities)) > 1, "severity_changes": sev_changes,
        })
    order = {"reaparecido": 0, "activo": 1, "no_observado": 2, "solucionado": 3}
    rows.sort(key=lambda r: (order[r["status"]], _SEV_RANK.get(r["severity"], 9), r["title"]))
    return rows


def evolution_chart(points: list[dict], *, width: int = 640, height: int = 220) -> dict | None:
    """Gráfico de evolución de la puntuación técnica (0-100) con ejes y etiquetas."""
    if not points:
        return None
    pad_l, pad_r, pad_t, pad_b = 36, 30, 18, 30
    inner_w, inner_h = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(points)
    step = inner_w / (n - 1) if n > 1 else 0
    coords = []
    for i, p in enumerate(points):
        x = pad_l + (i * step if n > 1 else inner_w / 2)
        y = pad_t + inner_h - (p["score"] / 100) * inner_h
        coords.append({**p, "x": round(x, 1), "y": round(y, 1)})
    line = " ".join(f"{c['x']},{c['y']}" for c in coords)
    area = f"{coords[0]['x']},{pad_t + inner_h} {line} {coords[-1]['x']},{pad_t + inner_h}"
    grid = [{"value": v, "y": round(pad_t + inner_h - v / 100 * inner_h, 1)} for v in (0, 25, 50, 75, 100)]
    bands = [  # umbrales de nota (A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60)
        {"label": g, "y": round(pad_t + inner_h - t / 100 * inner_h, 1)} for g, t in (("A", 90), ("C", 70), ("D", 60))
    ]
    return {"width": width, "height": height, "points": coords, "line": line, "area": area,
            "grid": grid, "bands": bands, "x0": pad_l, "x1": width - pad_r, "base": pad_t + inner_h}


# ---------------------------------------------------------------------------
# Comparador de sitios
# ---------------------------------------------------------------------------

MAX_COMPARE = 8


def build_comparison(sites_records: list[ScanRecord], priorities: dict | None, groups_of) -> dict:
    """Comparación entre el último análisis guardado de varios sitios.

    `groups_of(findings)` agrupa hallazgos como lo hace el informe, para que la
    comparación hable el mismo idioma (mismo título, misma recomendación).
    """
    sites = []
    for rec in sites_records:
        findings = security_findings(rec)
        risk = risk_of(rec)
        p = personalized(findings, priorities)
        counts = severity_counts(findings)
        acts = actionable(findings)
        evaluated_aspects = {aspect_of(f) for f in findings}
        aspect_data = {}
        for a in aspects():
            in_aspect = [f for f in findings if aspect_of(f) == a.key]
            aspect_data[a.key] = {
                "evaluated": a.key in evaluated_aspects,
                "findings": sum(1 for f in acts if aspect_of(f) == a.key),
                "score": technical_score(in_aspect) if in_aspect else None,
            }
        groups = groups_of(acts)
        coverage = next((f for f in rec.findings if f.get("id", "").startswith("scan_blocked_by_interstitial")), None)
        compliance = rec.artifacts.get("data_privacy", {}).get("compliance_21719")
        sites.append({
            "target": rec.target, "scan_id": rec.id, "scanned_at": rec.scanned_at, "mode": rec.mode,
            "technical": risk["score"], "grade": risk["grade"],
            "custom": p.score, "custom_grade": p.grade,
            "counts": counts, "total": sum(counts.values()),
            "aspects": aspect_data,
            "modules": sorted({f.get("module") for f in rec.findings if f.get("module")}),
            "groups": [
                {"base_id": g["base_id"], "title": (g.get("plain") or {}).get("title") or g["title"],
                 "tech_title": g["title"], "severity": g["severity"], "count": g["count"],
                 "category": g["category"], "aspect_key": aspect_of(g["items"][0]),
                 "aspect": aspect_label(aspect_of(g["items"][0])),
                 "recommendation": g["shared_recommendation"] or g["items"][0].get("recommendation", "")}
                for g in groups
            ],
            "coverage_blocked": coverage is not None,
            "compliance": compliance.get("totals") if compliance else None,
        })

    # Problemas compartidos y exclusivos, por identificador base del control.
    owners: dict[str, list[int]] = {}
    for i, s in enumerate(sites):
        for g in s["groups"]:
            owners.setdefault(g["base_id"], [])
            if i not in owners[g["base_id"]]:
                owners[g["base_id"]].append(i)
    shared, exclusive = [], {i: [] for i in range(len(sites))}
    for bid, idxs in owners.items():
        sample = next(g for g in sites[idxs[0]]["groups"] if g["base_id"] == bid)
        worst = min((g["severity"] for i in idxs for g in sites[i]["groups"] if g["base_id"] == bid),
                    key=lambda s: _SEV_RANK.get(s, 9))
        entry = {"base_id": bid, "title": sample["title"], "tech_title": sample.get("tech_title", sample["title"]),
                 "severity": worst, "aspect": sample["aspect"],
                 "aspect_key": sample["aspect_key"], "category": sample["category"], "sites": idxs}
        if len(idxs) > 1:
            shared.append(entry)
        else:
            exclusive[idxs[0]].append(entry)
    shared.sort(key=lambda e: (-len(e["sites"]), _SEV_RANK.get(e["severity"], 9)))

    # Advertencias de compatibilidad: la comparación no oculta las diferencias de alcance.
    warnings = []
    if len({s["mode"] for s in sites}) > 1:
        warnings.append("Los sitios se analizaron con tipos de análisis distintos (pasivo y auditoría): "
                        "la auditoría puede detectar más problemas.")
    if len({tuple(s["modules"]) for s in sites}) > 1:
        warnings.append("No todos los sitios se analizaron con los mismos módulos. Los aspectos no evaluados "
                        "aparecen como «No evaluado» y no se cuentan como correctos.")
    dates = [datetime.fromisoformat(s["scanned_at"]) for s in sites]
    if dates and (max(dates) - min(dates)).days > 30:
        warnings.append("Hay más de 30 días entre el análisis más antiguo y el más reciente; "
                        "conviene volver a analizar para comparar en igualdad de condiciones.")
    for s in sites:
        if s["coverage_blocked"]:
            warnings.append(f"El análisis de {s['target']} fue bloqueado por una página intermedia "
                            "(protección anti-bot): sus resultados no describen el sitio real.")

    best = max(sites, key=lambda s: s["technical"]) if sites else None
    compared_aspects = [{"key": a.key, "label": a.label} for a in aspects()
                        if any(s["aspects"][a.key]["evaluated"] for s in sites)]
    return {"sites": sites, "shared": shared, "exclusive": exclusive, "warnings": warnings,
            "best": best["target"] if best and len(sites) > 1 else None,
            "aspects": compared_aspects,
            "explain": explain_comparison(sites, exclusive, compared_aspects)}


#: Diferencia mínima (puntos) para considerar «relevante» una ventaja: equivale
#: a un tramo de nota (A ≥ 90 · B ≥ 80 · …). Por debajo se habla de resultados similares.
RELEVANT_GAP = 10


def _host(target: str) -> str:
    from urllib.parse import urlparse  # noqa: PLC0415
    try:
        return urlparse(target).hostname or target
    except ValueError:
        return target


def _join(items: list[str]) -> str:
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " y " + items[-1]


def explain_comparison(sites: list[dict], exclusive: dict, compared_aspects: list[dict]) -> dict:
    """Explica la comparación en lenguaje sencillo, **solo** con datos reales.

    - Un aspecto se compara únicamente entre los sitios donde fue evaluado: no
      se premia ni se penaliza a un sitio por una prueba que no se le aplicó.
    - Una ventaja es «relevante» si alcanza RELEVANT_GAP puntos; si no, se dice
      que los resultados son similares. Nunca se declara a un sitio «mejor en
      todo» si otro lo supera en algún aspecto.
    """
    n = len(sites)
    if n < 2:
        return {}
    hosts = [_host(s["target"]) for s in sites]

    # 1. Tabla por aspecto: puntuación, mejor y peor entre los evaluados.
    rows = []
    for a in compared_aspects:
        cells = []
        for i, s in enumerate(sites):
            d = s["aspects"][a["key"]]
            severe = sum(1 for g in s["groups"]
                         if g["aspect_key"] == a["key"] and g["severity"] in ("critical", "high"))
            cells.append({"site": i, "evaluated": d["evaluated"], "score": d["score"],
                          "findings": d["findings"], "severe": severe, "rank": ""})
        scored = [c for c in cells if c["evaluated"] and c["score"] is not None]
        gap = 0
        if len(scored) >= 2:
            hi = max(c["score"] for c in scored)
            lo = min(c["score"] for c in scored)
            gap = hi - lo
            if gap >= RELEVANT_GAP:
                for c in scored:
                    c["rank"] = "best" if c["score"] == hi else ("worst" if c["score"] == lo else "")
        rows.append({"key": a["key"], "label": a["label"], "cells": cells, "gap": gap,
                     "relevant": gap >= RELEVANT_GAP, "compared": len(scored)})

    # 2. Ventajas y desventajas de cada sitio.
    per_site = []
    for i in range(n):
        mine = [r["cells"][i] for r in rows]
        distinct = sorted(exclusive.get(i, []), key=lambda e: _SEV_RANK.get(e["severity"], 9))
        per_site.append({
            "site": i, "host": hosts[i],
            "advantages": [r["label"] for r, c in zip(rows, mine) if c["rank"] == "best"],
            "disadvantages": [r["label"] for r, c in zip(rows, mine) if c["rank"] == "worst"],
            "good": [r["label"] for r, c in zip(rows, mine) if c["evaluated"] and c["findings"] == 0],
            "improve": [r["label"] for r, c in zip(rows, mine) if c["evaluated"] and c["findings"] > 0],
            "severe_aspects": [r["label"] for r, c in zip(rows, mine) if c["severe"]],
            "not_evaluated": [r["label"] for r, c in zip(rows, mine) if not c["evaluated"]],
            "distinct": [{"title": e["title"], "severity": e["severity"]} for e in distinct[:4]],
            "distinct_more": max(0, len(distinct) - 4),
        })

    # 3. Resultado general.
    order = sorted(range(n), key=lambda i: -sites[i]["technical"])
    top, bottom = order[0], order[-1]
    spread = sites[top]["technical"] - sites[bottom]["technical"]
    tied_top = [i for i in order if sites[i]["technical"] == sites[top]["technical"]]
    with_severe = [i for i in range(n)
                   if sites[i]["counts"].get("critical", 0) + sites[i]["counts"].get("high", 0)]
    relevant = [r for r in rows if r["relevant"]]
    if spread < RELEVANT_GAP:
        lead = (f"Los resultados son similares: entre la mejor y la peor nota técnica hay {spread} "
                f"punto(s), menos de un tramo de nota.")
    elif len(tied_top) > 1:
        lead = f"{_join([hosts[i] for i in tied_top])} comparten la mejor nota técnica ({sites[top]['technical']}/100)."
    else:
        wins = per_site[top]["advantages"]
        lead = (f"{hosts[top]} obtiene los mejores resultados técnicos ({sites[top]['technical']}/100, "
                f"nota {sites[top]['grade']})"
                + (f", sobre todo por su mejor resultado en {_join([w.lower() for w in wins[:3]])}."
                   if wins else ", porque acumula menos problemas en conjunto."))
    points = []
    # Transparencia: si el sitio mejor ubicado tuvo menos aspectos evaluados, se dice.
    top_missing = per_site[top]["not_evaluated"]
    if spread >= RELEVANT_GAP and top_missing:
        points.append(f"Atención: en {hosts[top]} no se evaluaron {_join([m.lower() for m in top_missing])}; "
                      "su nota considera menos aspectos que la de los demás.")
    if spread >= RELEVANT_GAP and bottom not in tied_top:
        losses = per_site[bottom]["disadvantages"]
        points.append(f"{hosts[bottom]} presenta más problemas ({sites[bottom]['technical']}/100, "
                      f"nota {sites[bottom]['grade']})"
                      + (f", especialmente en {_join([x.lower() for x in losses[:3]])}." if losses else "."))
    if with_severe:
        points.append("Requieren atención prioritaria por tener hallazgos críticos o altos: "
                      f"{_join([hosts[i] for i in with_severe])}.")
    else:
        points.append("Ningún sitio tiene hallazgos críticos ni altos.")
    if relevant:
        points.append(f"Diferencias relevantes ({RELEVANT_GAP} puntos o más) en: "
                      + _join([r["label"].lower() for r in relevant]) + ".")
    else:
        points.append(f"No hay diferencias relevantes por aspecto: todas son menores a {RELEVANT_GAP} puntos.")

    # 4. Veredicto: reconoce liderazgos repartidos; no declara un ganador absoluto.
    leaders: dict[int, list[str]] = {}
    for r in relevant:
        for c in r["cells"]:
            if c["rank"] == "best":
                leaders.setdefault(c["site"], []).append(r["label"].lower())
    if len(leaders) > 1:
        parts = [f"{hosts[i]} destaca en {_join(v[:2])}"
                 for i, v in sorted(leaders.items(), key=lambda kv: -len(kv[1]))]
        verdict = "; ".join(parts) + ". Ningún sitio es mejor en todos los aspectos."
    elif len(leaders) == 1 and spread >= RELEVANT_GAP:
        i, v = next(iter(leaders.items()))
        verdict = f"{hosts[i]} presenta mejores resultados en {_join(v[:3])}."
    else:
        verdict = "Ningún sitio se distingue claramente de los demás en lo evaluado."
    if all(s["total"] for s in sites):
        verdict += " Ninguno está libre de problemas."

    # 5. Límites de la comparación (se suman a las advertencias de alcance).
    limits = ["Cada aspecto se compara solo entre los sitios donde fue evaluado: un aspecto no evaluado no suma ni resta."]
    if any(p["not_evaluated"] for p in per_site):
        limits.append("Algunos sitios no tienen todos los aspectos evaluados; aparecen como «No evaluado».")
    limits.append("Sitios de distinto tipo (tienda, noticias, institucional) usan funciones distintas: por ejemplo, "
                  "las pruebas de formularios o cookies solo generan hallazgos si el sitio los tiene. "
                  "Considera el tipo de sitio al interpretar las diferencias.")
    return {"lead": lead, "points": points, "verdict": verdict, "rows": rows, "per_site": per_site,
            "limits": limits, "gap": RELEVANT_GAP}


# ---------------------------------------------------------------------------
# Evidencias técnicas: resumen legible (el texto original se conserva aparte)
# ---------------------------------------------------------------------------

import re as _re  # noqa: E402

#: Cabecera -> (grupo, explicación sencilla). Solo describe; no evalúa.
_HEADER_INFO = {
    "server": ("server", "Programa del servidor web"),
    "x-powered-by": ("server", "Tecnología con la que está hecho el sitio"),
    "via": ("server", "Servidores intermedios por los que pasó la respuesta"),
    "cf-ray": ("server", "Identificador de la red de distribución (CDN)"),
    "x-cache": ("server", "Caché de la red de distribución (CDN)"),
    "x-served-by": ("server", "Servidor de la red de distribución (CDN)"),
    "strict-transport-security": ("conn", "Obliga al navegador a usar siempre HTTPS"),
    "alt-svc": ("conn", "Protocolos de conexión alternativos que ofrece el servidor"),
    "content-security-policy": ("policy", "Regla que limita desde dónde se carga el contenido"),
    "content-security-policy-report-only": ("policy", "Regla de contenido en modo «solo informar»"),
    "x-frame-options": ("policy", "Impide mostrar el sitio dentro de otro sitio"),
    "x-content-type-options": ("policy", "Obliga a respetar el tipo de cada archivo"),
    "referrer-policy": ("policy", "Controla qué información se envía al salir hacia otros sitios"),
    "permissions-policy": ("policy", "Limita funciones como cámara, micrófono o ubicación"),
    "cross-origin-opener-policy": ("policy", "Aísla las ventanas del sitio de las de otros sitios"),
    "cross-origin-resource-policy": ("policy", "Indica qué sitios pueden usar sus archivos"),
    "cross-origin-embedder-policy": ("policy", "Exige permiso explícito a los recursos externos"),
    "x-xss-protection": ("policy", "Filtro antiguo que los navegadores actuales ignoran"),
    "set-cookie": ("cookies", "Cookie que el sitio guarda en el navegador"),
    "access-control-allow-origin": ("external", "Qué otros sitios pueden leer las respuestas (CORS)"),
    "access-control-allow-credentials": ("external", "Si se comparten respuestas con sesión (CORS)"),
}
#: Protecciones que se esperan en una página HTTPS: si faltan se indica «No enviada».
_EXPECTED = ("strict-transport-security", "content-security-policy", "x-frame-options",
             "x-content-type-options", "referrer-policy", "permissions-policy")
_EV_GROUPS = (
    ("server", "Información del servidor", "monitor", "Qué software y servicios intermedios se identifican."),
    ("conn", "Protección de conexiones", "lock", "Cómo se protege la conexión entre el visitante y el sitio."),
    ("policy", "Políticas de seguridad", "shield", "Reglas que el sitio envía al navegador para protegerse."),
    ("cookies", "Cookies", "eye", "Cookies que guarda el sitio (se muestra solo su nombre y atributos)."),
    ("external", "Recursos externos", "layers", "Archivos y servicios de otros dominios que usa la página."),
    ("dns", "Información DNS y correo", "globe", "Configuración del dominio para el correo y su autenticidad."),
)
#: Hallazgos que se refieren a cada cabecera: si hay uno abierto, la cabecera no se marca como correcta.
_HEADER_FINDINGS = {
    "strict-transport-security": ("hsts_",), "content-security-policy": ("csp_",),
    "content-security-policy-report-only": ("csp_",), "set-cookie": ("cookie_",),
    "x-frame-options": ("xfo_",), "referrer-policy": ("referrer_",), "permissions-policy": ("permissions_",),
    "server": ("server_version",), "x-powered-by": ("powered_by",), "x-content-type-options": ("xcto_",),
    "cross-origin-opener-policy": ("coop_",), "cross-origin-resource-policy": ("corp_",),
    "x-xss-protection": ("xss_protection",), "access-control-allow-origin": ("cors_",),
}
_HEADER_SPLIT = _re.compile(r";\s(?=[A-Za-z0-9-]{2,60}:\s)")


def _parse_headers(evidence: str) -> list[tuple[str, str]]:
    out = []
    for part in _HEADER_SPLIT.split(evidence or ""):
        name, sep, value = part.partition(": ")
        if sep and _re.fullmatch(r"[A-Za-z0-9-]{2,60}", name):
            out.append((name.lower(), value.strip()))
    return out


def _cookie_summary(value: str) -> str:
    """'sid=abc123; Path=/; Secure' -> 'sid · Path=/; Secure' (nunca muestra el valor)."""
    first, _, attrs = value.partition(";")
    name = first.split("=", 1)[0].strip() or "(sin nombre)"
    return f"{name} · valor oculto" + (f" · {attrs.strip()}" if attrs.strip() else "")


def _tone_for(status: str) -> str:
    return "good" if status == "pass" else ("warn" if status in ACTIONABLE else "neutral")


def evidence_overview(findings: list[dict], plain_for=None) -> dict | None:
    """Agrupa la evidencia técnica en un resumen legible.

    Las cabeceras salen de la evidencia guardada por el control de cabeceras de
    la página principal; los grupos de conexión, recursos externos y correo se
    arman con los hallazgos reales de esas categorías. El texto original se
    devuelve intacto en `raw` para mostrarlo en un bloque desplegable.
    """
    plain_for = plain_for or (lambda _b: None)
    groups = {key: [] for key, *_ in _EV_GROUPS}
    raw = ""
    for f in findings:
        if f.get("category") == "HTTP Headers" and "@" not in f.get("id", "") and ": " in str(f.get("evidence") or ""):
            raw = str(f["evidence"])
            break
    headers = _parse_headers(raw)
    seen = set()
    for name, value in headers:
        info = _HEADER_INFO.get(name)
        if not info:
            continue
        group, note = info
        shown = _cookie_summary(value) if name == "set-cookie" else (value if len(value) <= 140 else value[:140] + "…")
        flagged = any(base_id(f.get("id", "")).startswith(_HEADER_FINDINGS.get(name, ("\0",)))
                      and f.get("status") in ACTIONABLE for f in findings)
        tone = "warn" if flagged else ("neutral" if group == "server" else "good")
        groups[group].append({"label": name, "value": shown + (" · con observaciones (ver hallazgos)" if flagged else ""),
                              "note": note, "tone": tone})
        seen.add(name)
    if headers:
        for name in _EXPECTED:
            if name not in seen:
                group, note = _HEADER_INFO[name]
                groups[group].append({"label": name, "value": "No enviada", "note": note, "tone": "warn"})

    def add_findings(group: str, categories: tuple[str, ...]):
        for f in findings:
            if f.get("category") in categories and f.get("status") in ("pass", "fail", "warning", "info"):
                p = plain_for(base_id(f.get("id", "")))
                groups[group].append({"label": (p or {}).get("title") or f.get("title", ""),
                                      "value": "", "note": (p or {}).get("tech") or f.get("title", ""),
                                      "tone": _tone_for(f.get("status", ""))})

    add_findings("conn", ("TLS/SSL", "Redirecciones"))
    add_findings("external", ("JavaScript y recursos", "CORS"))
    add_findings("dns", ("DNS y Correo",))

    out = []
    for key, title, icon, summary in _EV_GROUPS:
        items = groups[key]
        if not items:
            continue
        # Lo que requiere atención primero; sin duplicados exactos.
        uniq, keys = [], set()
        for it in sorted(items, key=lambda it: {"warn": 0, "neutral": 1, "good": 2}[it["tone"]]):
            k = (it["label"], it["value"])
            if k not in keys:
                keys.add(k)
                uniq.append(it)
        warn = sum(1 for it in uniq if it["tone"] == "warn")
        out.append({"key": key, "title": title, "icon": icon, "summary": summary, "items": uniq[:12],
                    "more": max(0, len(uniq) - 12), "warn": warn,
                    "status": (f"{warn} punto(s) a revisar" if warn else "Sin observaciones")})
    if not out:
        return None
    return {"groups": out, "raw": raw}


# ---------------------------------------------------------------------------
# Trazabilidad de inspecciones: estado, configuración y cambios entre versiones
# ---------------------------------------------------------------------------

def inspection_status(record: ScanRecord) -> dict:
    """Estado de una inspección guardada, a partir de sus propios resultados."""
    if _blocked(record):
        return {"key": "bloqueada", "label": "Bloqueada (anti-bot)", "tone": "critical",
                "note": "Una protección anti-bot impidió observar el sitio: sus resultados no lo describen."}
    errors = sum(1 for f in record.findings if f.get("confidence") == "unverified")
    if errors:
        return {"key": "parcial", "label": "Completada con límites", "tone": "warn",
                "note": f"{errors} control(es) no pudieron evaluarse en esta inspección."}
    return {"key": "completa", "label": "Completada", "tone": "good", "note": ""}


def _config_snapshot(record: ScanRecord) -> dict[str, dict[str, str]]:
    """Configuración observable registrada en una versión (solo datos guardados)."""
    headers: dict[str, str] = {}
    for f in record.findings:
        if f.get("category") == "HTTP Headers" and "@" not in f.get("id", "") and ": " in str(f.get("evidence") or ""):
            headers = {k: v for k, v in _parse_headers(str(f["evidence"]))
                       if k in _HEADER_INFO and k != "set-cookie"}
            cookies_from_headers = [v.split("=", 1)[0].strip() for k, v in _parse_headers(str(f["evidence"]))
                                    if k == "set-cookie"]
            break
    else:
        cookies_from_headers = []
    cookies = {c: "presente" for c in cookies_from_headers if c}
    for f in record.findings:
        fid = f.get("id", "")
        if fid.startswith("cookie_") and "@" in fid:
            cookies.setdefault(fid.split("@", 1)[1], "presente")

    def by_category(cats: tuple[str, ...]) -> dict[str, str]:
        out = {}
        for f in record.findings:
            if f.get("category") in cats and f.get("confidence") != "unverified":
                p = plain_for_title(f)
                out[p] = {"pass": "correcto", "info": "informativo"}.get(f.get("status"), "con observaciones")
        return out

    techs = {}
    for f in record.findings:
        if base_id(f.get("id", "")) in ("tech_detected", "js_library_detected", "tech_version_disclosure",
                                         "component_version_disclosure"):
            techs[f.get("title", "")] = "detectada"
    for a in (record.surface_map() or {}).get("assets", []):
        for t in a.get("technologies", []) or []:
            techs.setdefault(t, "detectada")
    return {
        "headers": headers, "cookies": cookies, "techs": techs,
        "privacy": by_category(("Datos Personales", "Consentimiento", "Transferencias")),
        "dns": by_category(("DNS y Correo",)),
    }


def plain_for_title(f: dict) -> str:
    from idata_sentinel.docs.learning import plain_language_for  # noqa: PLC0415
    return (plain_language_for(base_id(f.get("id", ""))) or {}).get("title") or f.get("title", "")


_CONFIG_LABELS = (
    ("headers", "Encabezados de seguridad"), ("cookies", "Cookies"), ("privacy", "Rastreadores y privacidad"),
    ("dns", "DNS y correo"), ("techs", "Tecnologías detectadas"),
)


def config_changes(older: ScanRecord, newer: ScanRecord) -> list[dict]:
    """Qué cambió en la configuración observable entre dos versiones.

    Si la versión anterior o la nueva no registró un dato (por ejemplo, el
    módulo no se ejecutó), ese grupo se marca como «sin datos para comparar»
    en lugar de inventar un cambio.
    """
    a, b = _config_snapshot(older), _config_snapshot(newer)
    out = []
    for key, label in _CONFIG_LABELS:
        before, after = a[key], b[key]
        if not before and not after:
            continue
        if not before or not after:
            out.append({"key": key, "label": label, "comparable": False, "added": [], "removed": [], "changed": [],
                        "note": "Solo una de las dos inspecciones registró estos datos: no se pueden comparar."})
            continue
        added = sorted(k for k in after if k not in before)
        removed = sorted(k for k in before if k not in after)
        changed = sorted((k, before[k], after[k]) for k in after if k in before and before[k] != after[k])
        out.append({"key": key, "label": label, "comparable": True, "added": added, "removed": removed,
                    "changed": [{"name": k, "before": x, "after": y} for k, x, y in changed],
                    "note": "" if (added or removed or changed) else "Sin cambios."})
    return out


def version_steps(records: list[ScanRecord], numbers: dict[int, int]) -> list[dict]:
    """Resumen de cada tramo entre versiones consecutivas de una selección (≥ 2)."""
    steps = []
    for older, newer in zip(records, records[1:]):
        c = compare_versions(older, newer)
        steps.append({"from": numbers.get(older.id), "to": numbers.get(newer.id),
                      "from_id": older.id, "to_id": newer.id,
                      "score_from": older.score, "score_to": newer.score, "delta": newer.score - older.score,
                      "new": len(c["new"]), "resolved": len(c["resolved"]), "not_observed": len(c["not_observed"]),
                      "worsened": len(c["worsened"]), "improved": len(c["improved"]), "same_scope": c["same_scope"]})
    return steps
