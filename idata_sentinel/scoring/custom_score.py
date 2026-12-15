"""Puntuación personalizada según las prioridades del usuario.

Es un cálculo **independiente** de la puntuación técnica y no la reemplaza:

- La puntuación técnica (`risk_engine.calculate`) no cambia: misma fórmula,
  mismos pesos y mismos umbrales de `weights.yaml`.
- La personalizada aplica **la misma fórmula** a los mismos hallazgos, pero
  multiplica el peso de cada hallazgo por el factor de la prioridad que el
  usuario asignó a su aspecto (`aspects.yaml`).

Propiedades verificables (tests/test_custom_score.py):

1. Con todos los aspectos en «Media» (factor 1) la personalizada es **idéntica**
   a la técnica.
2. Subir la prioridad de un aspecto con hallazgos nunca sube la nota; bajarla
   nunca la baja.
3. La severidad de un hallazgo nunca cambia: la prioridad solo escala cuánto
   pesa en esta puntuación. Ningún hallazgo se oculta ni se elimina.
4. El techo por severidad (`severity_caps`: un crítico limita la nota a 59) se
   aplica a los hallazgos de aspectos con prioridad Media o superior. Con
   prioridad Baja o Muy baja el hallazgo sigue restando (con menos peso) pero
   no impone el techo; con «No prioritaria» queda fuera de esta puntuación.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from idata_sentinel.modules.data_privacy.compliance import base_id
from idata_sentinel.scoring.risk_engine import _actionable, _finding_weight, _grade, _load_weights, _score_from_findings

_ASPECTS_PATH = Path(__file__).resolve().parent / "aspects.yaml"

#: (clave, etiqueta, factor). El factor multiplica el peso del hallazgo.
PRIORITY_LEVELS: tuple[tuple[str, str, float], ...] = (
    ("muy_alta", "Muy alta", 2.0),
    ("alta", "Alta", 1.5),
    ("media", "Media", 1.0),
    ("baja", "Baja", 0.5),
    ("muy_baja", "Muy baja", 0.25),
    ("no_prioritaria", "No prioritaria", 0.0),
)
DEFAULT_LEVEL = "media"
LEVEL_FACTOR = {key: factor for key, _, factor in PRIORITY_LEVELS}
LEVEL_LABEL = {key: label for key, label, _ in PRIORITY_LEVELS}
#: Desde este factor un hallazgo conserva el techo por severidad.
CAP_MIN_FACTOR = 1.0


@dataclass(frozen=True)
class Aspect:
    key: str
    label: str
    description: str
    ids: frozenset[str] = frozenset()
    categories: frozenset[str] = frozenset()

    def matches(self, finding: dict) -> bool:
        if not self.ids and not self.categories:
            return True  # aspecto comodín ("otros")
        return base_id(finding.get("id", "")) in self.ids or finding.get("category") in self.categories


@lru_cache(maxsize=1)
def aspects() -> tuple[Aspect, ...]:
    raw = yaml.safe_load(_ASPECTS_PATH.read_text(encoding="utf-8")) or []
    return tuple(
        Aspect(
            key=a["key"], label=a["label"], description=" ".join(a.get("description", "").split()),
            ids=frozenset(a.get("ids") or ()), categories=frozenset(a.get("categories") or ()),
        )
        for a in raw
    )


def aspect_keys() -> tuple[str, ...]:
    return tuple(a.key for a in aspects())


def aspect_label(key: str) -> str:
    return next((a.label for a in aspects() if a.key == key), key)


def aspect_of(finding: dict) -> str:
    for aspect in aspects():
        if aspect.matches(finding):
            return aspect.key
    return "otros"


def default_priorities() -> dict[str, str]:
    return {key: DEFAULT_LEVEL for key in aspect_keys()}


def validate_priorities(raw: dict) -> tuple[dict[str, str], list[str]]:
    """Valida en el servidor lo que llega del formulario.

    Devuelve (prioridades completas, errores). Un aspecto ausente queda en
    «Media»; un nivel desconocido es un error (no se corrige en silencio).
    """
    result = default_priorities()
    errors: list[str] = []
    for key in aspect_keys():
        value = raw.get(key)
        if value is None or value == "":
            continue
        if value not in LEVEL_FACTOR:
            errors.append(f"Nivel no válido para «{aspect_label(key)}».")
            continue
        result[key] = value
    return result, errors


def complete(priorities: dict | None) -> dict[str, str]:
    """Rellena aspectos nuevos (añadidos después de guardar un perfil) con «Media»."""
    base = default_priorities()
    for key, value in (priorities or {}).items():
        if key in base and value in LEVEL_FACTOR:
            base[key] = value
    return base


# ---------------------------------------------------------------------------
# cálculo
# ---------------------------------------------------------------------------

def _terms(findings: list[dict], factors: dict[str, float]) -> list[tuple[dict, float]]:
    """(hallazgo, puntos que resta) con el mismo retorno decreciente por
    severidad que `risk_engine._score_from_findings`."""
    weights = _load_weights()
    decay = weights.get("accumulation_decay", 1.0)
    by_severity: dict[str, list[tuple[float, dict]]] = {}
    for f in _actionable(findings):
        factor = factors.get(aspect_of(f), 1.0)
        if factor <= 0:
            continue
        by_severity.setdefault(f["severity"], []).append((_finding_weight(f, weights) * factor, f))
    terms: list[tuple[dict, float]] = []
    for group in by_severity.values():
        ordered = sorted(group, key=lambda item: item[0], reverse=True)
        terms.extend((f, w * (decay ** pos)) for pos, (w, f) in enumerate(ordered))
    return terms


def _cap(findings: list[dict], factors: dict[str, float]) -> tuple[int, str | None]:
    caps = _load_weights().get("severity_caps") or {}
    present = {f["severity"] for f in _actionable(findings) if factors.get(aspect_of(f), 1.0) >= CAP_MIN_FACTOR}
    applicable = [(cap, sev) for sev, cap in caps.items() if sev in present]
    if not applicable:
        return 100, None
    cap, sev = min(applicable)
    return cap, sev


def score_with_factors(findings: list[dict], factors: dict[str, float]) -> int | None:
    """None si ningún hallazgo evaluable queda con peso (todo «No prioritaria»)."""
    if all(factors.get(aspect_of(f), 1.0) <= 0 for f in findings) and findings:
        return None
    terms = _terms(findings, factors)
    if not terms:
        return 100
    penalty = sum(points for _, points in terms)
    cap, _ = _cap(findings, factors)
    return min(max(0, round(100 - penalty)), cap)


def technical_score(findings: list[dict]) -> int:
    """Puntuación técnica exacta (misma función que `risk_engine.calculate`)."""
    return _score_from_findings(findings, _load_weights())


@dataclass
class AspectBreakdown:
    key: str
    label: str
    description: str
    level: str
    level_label: str
    factor: float
    evaluated: bool
    findings: int
    technical_points: float
    custom_points: float

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class PersonalizedScore:
    technical: int
    technical_grade: str
    score: int | None
    grade: str | None
    priorities: dict[str, str]
    breakdown: list[AspectBreakdown] = field(default_factory=list)
    technical_cap: tuple[int, str | None] = (100, None)
    custom_cap: tuple[int, str | None] = (100, None)
    all_default: bool = True

    @property
    def delta(self) -> int | None:
        return None if self.score is None else self.score - self.technical

    @property
    def top_custom(self) -> list[AspectBreakdown]:
        return [a for a in sorted(self.breakdown, key=lambda a: -a.custom_points) if a.custom_points > 0][:5]

    @property
    def top_technical(self) -> list[AspectBreakdown]:
        return [a for a in sorted(self.breakdown, key=lambda a: -a.technical_points) if a.technical_points > 0][:5]

    def to_dict(self) -> dict:
        return {
            "technical": self.technical, "technical_grade": self.technical_grade,
            "score": self.score, "grade": self.grade, "delta": self.delta,
            "priorities": self.priorities, "all_default": self.all_default,
            "technical_cap": {"value": self.technical_cap[0], "severity": self.technical_cap[1]},
            "custom_cap": {"value": self.custom_cap[0], "severity": self.custom_cap[1]},
            "breakdown": [a.to_dict() for a in self.breakdown],
        }


def personalized(findings: list[dict], priorities: dict | None) -> PersonalizedScore:
    """`findings`: hallazgos del eje de seguridad de **un** análisis."""
    prios = complete(priorities)
    factors = {k: LEVEL_FACTOR[v] for k, v in prios.items()}
    ones = {k: 1.0 for k in prios}

    technical = technical_score(findings)
    custom = score_with_factors(findings, factors)

    tech_terms = _terms(findings, ones)
    custom_terms = _terms(findings, factors)
    evaluated = {aspect_of(f) for f in findings}
    counts: dict[str, int] = {}
    for f in _actionable(findings):
        counts[aspect_of(f)] = counts.get(aspect_of(f), 0) + 1

    def points(terms, key):
        return round(sum(p for f, p in terms if aspect_of(f) == key), 1)

    breakdown = [
        AspectBreakdown(
            key=a.key, label=a.label, description=a.description,
            level=prios[a.key], level_label=LEVEL_LABEL[prios[a.key]], factor=factors[a.key],
            evaluated=a.key in evaluated, findings=counts.get(a.key, 0),
            technical_points=points(tech_terms, a.key), custom_points=points(custom_terms, a.key),
        )
        for a in aspects()
    ]
    return PersonalizedScore(
        technical=technical, technical_grade=_grade(technical),
        score=custom, grade=_grade(custom) if custom is not None else None,
        priorities=prios, breakdown=breakdown,
        technical_cap=_cap(findings, ones), custom_cap=_cap(findings, factors),
        all_default=all(v == DEFAULT_LEVEL for v in prios.values()),
    )


def gain_if_fixed(findings: list[dict], finding_ids: set[str]) -> int:
    """Puntuación técnica que se obtendría si se corrigieran esos hallazgos
    (misma fórmula, sin ellos). Es una estimación: no considera hallazgos
    nuevos que pudieran aparecer."""
    remaining = [f for f in findings if f.get("id") not in finding_ids]
    return technical_score(remaining)
