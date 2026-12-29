"""Centro de aprendizaje: glosario interactivo y guías de uso (data/*.yaml).

Una sola fuente para la página /ayuda, los paneles emergentes de términos y la
ayuda contextual de cada módulo.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

_DATA = Path(__file__).resolve().parent.parent / "data"


def _collapse(text) -> str:
    return " ".join(str(text or "").split())


@lru_cache(maxsize=1)
def glossary_entries() -> dict[str, dict]:
    raw = yaml.safe_load((_DATA / "glossary.yaml").read_text(encoding="utf-8")) or []
    keys = ("term", "full", "short", "what", "purpose", "why", "example", "risk")
    return {e["key"]: {k: _collapse(e.get(k, "")) for k in keys} for e in raw}


@lru_cache(maxsize=1)
def learning_center() -> dict:
    return yaml.safe_load((_DATA / "help_center.yaml").read_text(encoding="utf-8")) or {}


@lru_cache(maxsize=1)
def help_topics() -> dict[str, dict]:
    """Guías marcadas como ayuda contextual, por clave."""
    return {
        g["key"]: {"title": g["title"], "summary": _collapse(g["summary"]), "steps": list(g.get("steps", [])),
                   "tip": _collapse(g.get("tip", "")), "link": g.get("link", "")}
        for g in learning_center().get("guides", []) if g.get("context")
    }


@lru_cache(maxsize=1)
def _plain_language() -> tuple[dict[str, dict], tuple[tuple[str, dict], ...]]:
    raw = yaml.safe_load((_DATA / "plain_language.yaml").read_text(encoding="utf-8")) or {}
    entries = {k: {f: _collapse(v.get(f, "")) for f in ("title", "what", "why", "tech")}
               for k, v in raw.items() if isinstance(v, dict)}
    exact = {k: v for k, v in entries.items() if not k.endswith("_")}
    prefixes = tuple(sorted(((k, v) for k, v in entries.items() if k.endswith("_")),
                            key=lambda kv: -len(kv[0])))
    return exact, prefixes


def plain_language_for(base: str) -> dict | None:
    """Presentación en lenguaje sencillo de un tipo de hallazgo (data/plain_language.yaml).

    Solo afecta a cómo se presenta: severidad, estado y textos originales no cambian.
    Devuelve None si el tipo no tiene ficha; entonces se usa el texto original.
    """
    exact, prefixes = _plain_language()
    if base in exact:
        return exact[base]
    for prefix, entry in prefixes:
        if base.startswith(prefix):
            return entry
    return None


def glossary_key_for(term: str) -> str | None:
    """Clave del glosario para un término del glosario breve de hallazgos."""
    lowered = term.lower()
    for key, entry in glossary_entries().items():
        if entry["term"].lower() == lowered or key == lowered:
            return key
    return {"x-frame-options": "xfo", "referrer-policy": "referrer",
            "permissions-policy": "permissions"}.get(lowered)
