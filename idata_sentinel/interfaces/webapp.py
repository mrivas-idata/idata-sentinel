"""App web de IDATA Sentinel (plan maestro §9.2).

Cola asíncrona en memoria: un escaneo tarda minutos por el rate limit, así que la
petición HTTP dispara un job y devuelve enseguida. Es el MVP que el plan describe;
Celery/APScheduler y Supabase entran en la Fase 7.

**Control de acceso — cuentas de usuario.** Toda página con datos exige una
sesión iniciada (`/ingresar`). Cada cuenta ve y modifica **solo sus propios**
objetivos, análisis, informes y prioridades: el almacén de datos se elige en el
servidor a partir de la sesión (ver `storage/accounts.py`), nunca a partir de un
identificador enviado por el navegador. No existe un modo "abierto".
"""
from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import logging
import os
import re
import secrets
import time
from email.message import EmailMessage
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import quote, urlparse

from functools import lru_cache

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException as StarletteHTTPException

from idata_sentinel.core.authorization import AuthorizationRequest
from idata_sentinel.core.engine import Engine, ScanRequest
from idata_sentinel.docs import all_modules
from idata_sentinel.modules.asset_inventory.module import AssetInventoryModule
from idata_sentinel.modules.data_privacy.compliance import base_id
from idata_sentinel.modules.data_privacy.module import DataPrivacyModule
from idata_sentinel.modules.monitoring.alerts import EmailConfig, EmailNotifier
from idata_sentinel.modules.monitoring.module import MonitoringModule
from idata_sentinel.modules.monitoring.scheduler import MonitorScheduler
from idata_sentinel.modules.vuln_identification.module import VulnIdentificationModule
from idata_sentinel.reporting.branding import load_branding
from idata_sentinel.reporting.charts import (
    SEVERITY_COLORS,
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    grade_color,
    severity_color,
    severity_label,
    severity_segments,
    sparkline,
)
from idata_sentinel.reporting.report_builder import build_report_context
from idata_sentinel.scoring import custom_score
from idata_sentinel.scoring.risk_engine import SECURITY, calculate, modules_for_domain
from idata_sentinel.core import domain_verify
from idata_sentinel.storage.credits import FEATURES as CREDIT_FEATURES
from idata_sentinel.storage.credits import OVERRIDE_KINDS as CREDIT_OVERRIDE_KINDS
from idata_sentinel.storage.credits import REFILL_MODES as CREDIT_REFILL_MODES
from idata_sentinel.storage.credits import WEEKDAYS as CREDIT_WEEKDAYS
from idata_sentinel.storage.credits import CreditError, CreditStore
from idata_sentinel.storage.domain_verification import DomainVerifications
from idata_sentinel.storage.db import DEFAULT_DB_PATH, ScanRecord, ScanStore
from idata_sentinel.storage.pg import database_url as pg_database_url
from idata_sentinel.storage.accounts import (
    MAIN_STORE, PASSWORD_MIN, AccountError, AccountStore, User, accounts_path_for, mask_email,
    normalize_email, restrict_permissions, user_store_path,
)
from idata_sentinel.core.net_guard import is_public_ip, literal_ip, private_targets_allowed
from idata_sentinel.interfaces import insights
from idata_sentinel.docs.learning import (glossary_entries, glossary_key_for, help_topics, learning_center,
                                          plain_language_for)

logger = logging.getLogger(__name__)

_BASE_DIR = Path(__file__).resolve().parent
#: Cookie de sesión: contiene un token aleatorio; la base solo guarda su hash.
SESSION_COOKIE = "idata_sesion"
#: Cookie anti-CSRF de los formularios previos a iniciar sesión (doble envío).
PRE_CSRF_COOKIE = "idata_formulario"

HTTPS_ENV = "IDATA_SENTINEL_HTTPS"
SETUP_KEY_FILENAME = "CLAVE-CONFIGURACION-INICIAL.txt"
REGISTRATION_ENV = "IDATA_SENTINEL_REGISTRO"   # aprobacion (predeterminado) | abierto | cerrado
#: Dirección pública de la plataforma (p. ej. https://sentinel.ejemplo.cl) para los enlaces de los correos.
PUBLIC_URL_ENV = "IDATA_SENTINEL_URL_PUBLICA"

#: Límites contra abuso (por cuenta y del servidor completo).
MAX_RUNNING_PER_USER = 2
MAX_RUNNING_TOTAL = 6
MAX_SCANS_PER_HOUR = 30
LOGIN_FAILS_PER_IP = 20          # en 15 minutos
REGISTRATIONS_PER_IP = 5         # por hora
MAX_BODY_BYTES = 1024 * 1024     # cuerpo máximo de una petición (formularios)
JOB_RETENTION_SECONDS = 24 * 3600

#: Almacén de datos de la cuenta de la petición en curso. Lo fija `require_auth`
#: y vive solo en el contexto de esa petición. Sin sesión no hay almacén: el
#: acceso falla cerrado (RuntimeError) en lugar de caer en datos de otra cuenta.
_CURRENT_STORE: contextvars.ContextVar[ScanStore | None] = contextvars.ContextVar("sentinel_store", default=None)
_CURRENT_USER: contextvars.ContextVar[User | None] = contextvars.ContextVar("sentinel_user", default=None)


class _CurrentUserStore:
    """`app.state.store`: delega en el almacén de la cuenta con sesión activa."""

    def __getattr__(self, name):
        store = _CURRENT_STORE.get()
        if store is None:
            raise RuntimeError("Acceso a datos sin una sesión autenticada.")
        return getattr(store, name)

_MODULE_ALIASES = {
    "vuln": "vuln_identification",
    "assets": "asset_inventory",
    "privacy": "data_privacy",
}

#: Mínimo del modo pasivo (§1.2). Los re-escaneos programados lo respetan igual
#: que un escaneo manual.
MIN_RATE_LIMIT = 2.0

_COMPLIANCE_COLORS = {"brecha": "#d03b3b", "observacion": "#fab219", "sin_hallazgos": "#0ca30c"}
_COMPLIANCE_LABELS = {"brecha": "Brecha", "observacion": "Observación", "sin_hallazgos": "Sin hallazgos"}


@dataclass
class ScanJob:
    id: str
    target: str
    mode: str
    modules: str
    rate_limit: float
    #: Cuenta dueña del análisis: solo ella puede ver su progreso y su resultado.
    owner_id: int = 0
    started_ts: float = field(default_factory=time.time)
    status: str = "running"  # running | done | error
    stage: str = "Preparando el escaneo…"
    error: str = ""
    result: dict | None = None
    risk: dict | None = None
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    #: Créditos (fase 1: solo medición). `kind`: scan | rescan | compare | monitor.
    kind: str = "scan"
    quoted_cost: int = 0
    metrics_sink: Callable[..., None] | None = field(default=None, repr=False)
    #: Cobro de créditos: al terminar se llama con el resultado ("done" cobra; otro, devuelve).
    settle: Callable[[str], None] | None = field(default=None, repr=False)

    # -- solo presentación ---------------------------------------------------

    @property
    def host(self) -> str:
        return _host_of(self.target)

    @property
    def created_human(self) -> str:
        return _human_date(self.created_at)


def _lifespan_with_scheduler(poll_seconds: float):
    """Arranca el monitoreo junto a la app y lo detiene con ella."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Los monitores se crean con la CLI sobre la base principal, que pertenece
        # a la primera cuenta administradora: los re-escaneos se le asignan a ella.
        async def _rescan(monitor) -> None:
            owner = app.state.accounts.main_store_owner()
            job = ScanJob(
                id=secrets.token_urlsafe(16), target=monitor.target, mode=monitor.mode,
                modules=monitor.modules, rate_limit=MIN_RATE_LIMIT,
                owner_id=owner.id if owner else 0,
            )
            try:
                app.state.meter(job, owner.id if owner else None, kind="monitor")
            except Exception as exc:  # noqa: BLE001 — sin saldo: esta corrida se omite
                logger.warning("monitoreo omitido para un objetivo: %s", exc)
                return
            app.state.jobs[job.id] = job
            await _run_job(app.state.main_store, job, authorization=None, record=True)

        scheduler = MonitorScheduler(
            store=app.state.main_store, run_scan=_rescan, poll_seconds=poll_seconds
        )
        task = asyncio.create_task(scheduler.serve_forever())
        logger.info("monitoreo en proceso iniciado (cada %ss)", poll_seconds)
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    return lifespan


#: Módulos que ejecuta un análisis web (los que tienen costo en créditos).
SCAN_MODULES = ("vuln_identification", "asset_inventory", "data_privacy")

_LEDGER_LABELS = {"grant": "Créditos adicionales", "allowance": "Mesada (fase 2)", "adjust": "Ajuste",
                  "hold": "Reserva", "capture": "Cobro", "release": "Devolución", "renewal": "Renovación semanal",
                  "regen": "Regeneración", "exempt": "Exenta (administración)", "migration": "Migración",
                  "initial": "Créditos iniciales"}
_OPERATION_LABELS = {"scan": "Análisis", "rescan": "Reanálisis", "compare": "Comparación", "monitor": "Monitoreo",
                     "report_pdf": "Informe PDF"}


def _resolve_modules(raw: str) -> list[str] | None:
    raw = (raw or "").strip().lower()
    if not raw or raw == "all":
        return None
    # Sin repetidos (conservando el orden): «x,x» se cobra una vez y debe ejecutarse una vez.
    return list(dict.fromkeys(_MODULE_ALIASES.get(n.strip(), n.strip()) for n in raw.split(",") if n.strip()))


def _short_host(target: str) -> str:
    return target.replace("https://", "").replace("http://", "").rstrip("/")[:26]


# -- helpers de presentación ------------------------------------------------
# No alteran datos: dan formato legible a lo que ya se almacena.

_MONTHS = ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic")


def _host_of(target: str) -> str:
    """'https://www.ejemplo.cl/ruta?x=1' -> 'www.ejemplo.cl'. Si no se puede
    interpretar como URL, devuelve el texto original."""
    try:
        host = urlparse((target or "").strip()).hostname
    except ValueError:
        host = None
    return host or (target or "")


def _has_extra_url_parts(target: str) -> bool:
    """Si la URL trae algo más que esquema + host (ruta, query, puerto…)."""
    try:
        parsed = urlparse((target or "").strip())
    except ValueError:
        return True
    return bool(parsed.path.strip("/") or parsed.query or parsed.fragment or parsed.port
                or parsed.scheme not in ("https", ""))


def _human_date(iso: str) -> str:
    """'2026-12-14T10:22:05+00:00' -> '14 dic 2026, 10:22 UTC'."""
    try:
        dt = datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return iso or ""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return f"{dt.day} {_MONTHS[dt.month - 1]} {dt.year}, {dt:%H:%M} UTC"


_QUOTED = re.compile(r"\s*'[^']*'")
_SEVERE = ("critical", "high")


def _finding_groups(findings: list[dict]) -> list[dict]:
    """Agrupa para **mostrar** las apariciones del mismo control.

    La clave es (id base, severidad, estado): `cookie_insecure@a` y
    `cookie_insecure@b` son el mismo problema en dos cookies; dos ids base
    distintos nunca se combinan. Cada hallazgo original se conserva completo
    dentro de su grupo y los conteos se siguen calculando sobre los originales.
    """
    grouped: dict[tuple[str, str, str], list[dict]] = {}
    for f in findings:
        key = (base_id(f["id"]), f["severity"], f["status"])
        grouped.setdefault(key, []).append(f)

    groups = []
    for index, ((bid, severity, status), items) in enumerate(grouped.items(), start=1):
        titles = {f["title"] for f in items}
        title = items[0]["title"]
        if len(titles) > 1:
            # "Cookie 'a' sin flag Secure" + "Cookie 'b' sin flag Secure"
            # -> "Cookie sin flag Secure", solo si el resto del texto coincide.
            generic = {_QUOTED.sub("", t).strip() for t in titles}
            if len(generic) == 1:
                title = generic.pop()

        def shared(key: str, items=items):
            values = {f.get(key) for f in items}
            return items[0].get(key) if len(values) == 1 else None

        groups.append({
            "anchor": f"hallazgo-{index}",
            "base_id": bid,
            "severity": severity,
            "status": status,
            "category": items[0]["category"],
            "module": items[0].get("module", ""),
            "title": title,
            "count": len(items),
            "items": items,
            "shared_impact": shared("business_impact"),
            "shared_recommendation": shared("recommendation"),
            "glossary": _glossary_for(items),
            # Presentación en lenguaje sencillo; None = se usa el texto original.
            "plain": plain_language_for(bid),
        })
    return groups


#: Glosario de términos técnicos que aparecen en los textos de los hallazgos.
#: Se conservan los nombres oficiales; aquí solo se explican en español.
_GLOSSARY: tuple[tuple[str, str, str], ...] = (
    ("CSP", r"\bCSP\b|Content-Security-Policy",
     "Content-Security-Policy: cabecera que indica al navegador desde qué orígenes puede cargar scripts, estilos y otros recursos. Limita el impacto de un XSS."),
    ("HSTS", r"\bHSTS\b|Strict-Transport-Security",
     "Strict-Transport-Security: obliga al navegador a usar siempre HTTPS con el sitio durante el tiempo indicado en max-age."),
    ("COOP", r"\bCOOP\b|Cross-Origin-Opener-Policy",
     "Cross-Origin-Opener-Policy: aísla la ventana del sitio de las que abre o que lo abren desde otros orígenes."),
    ("CORP", r"\bCORP\b|Cross-Origin-Resource-Policy",
     "Cross-Origin-Resource-Policy: indica qué sitios pueden incrustar los recursos de este servidor."),
    ("COEP", r"\bCOEP\b|Cross-Origin-Embedder-Policy",
     "Cross-Origin-Embedder-Policy: exige que los recursos externos autoricen explícitamente ser cargados por la página."),
    ("CORS", r"\bCORS\b",
     "Cross-Origin Resource Sharing: reglas con las que un servidor permite que otros sitios lean sus respuestas desde el navegador."),
    ("SRI", r"\bSRI\b|Subresource Integrity|integrity",
     "Subresource Integrity: atributo integrity con una huella criptográfica que el navegador comprueba antes de ejecutar un archivo externo."),
    ("Secure", r"\bSecure\b",
     "Atributo de cookie que impide enviarla por conexiones HTTP sin cifrar."),
    ("HttpOnly", r"\bHttpOnly\b",
     "Atributo de cookie que impide leerla desde JavaScript; reduce el robo de sesión mediante XSS."),
    ("SameSite", r"\bSameSite\b",
     "Atributo de cookie que controla si se envía en peticiones originadas en otros sitios; ayuda a prevenir CSRF."),
    ("Referrer-Policy", r"Referrer-Policy",
     "Cabecera que decide cuánta información de la dirección de origen se comparte al navegar hacia otro sitio."),
    ("X-Frame-Options", r"X-Frame-Options|frame-ancestors|clickjacking",
     "Control que impide que el sitio se muestre dentro de un marco de otro sitio (protección contra clickjacking)."),
    ("X-XSS-Protection", r"X-XSS-Protection",
     "Cabecera antigua de filtro XSS. Los navegadores actuales la ignoran y puede introducir problemas; se reemplaza por CSP."),
    ("Permissions-Policy", r"Permissions-Policy",
     "Cabecera que limita qué funciones del navegador (cámara, micrófono, ubicación…) puede usar la página."),
    ("XSS", r"\bXSS\b",
     "Cross-Site Scripting: inyección de código JavaScript malicioso que se ejecuta en el navegador de los visitantes."),
    ("CSRF", r"\bCSRF\b",
     "Cross-Site Request Forgery: un sitio externo hace que el navegador del usuario envíe acciones no deseadas a otro sitio donde tiene sesión."),
    ("TLS", r"\bTLS\b|\bSSL\b",
     "Protocolo que cifra la conexión entre el navegador y el servidor (el candado de HTTPS)."),
    ("SPF", r"\bSPF\b", "Registro DNS que indica qué servidores pueden enviar correo en nombre del dominio."),
    ("DKIM", r"\bDKIM\b", "Firma criptográfica de los correos que permite verificar que no fueron alterados."),
    ("DMARC", r"\bDMARC\b", "Política DNS que indica qué hacer con correos que fallan SPF o DKIM; reduce la suplantación del dominio."),
    ("CVE", r"\bCVE\b|CVE-\d", "Identificador público de una vulnerabilidad conocida en un software o versión."),
    ("CDN", r"\bCDN\b", "Red de distribución de contenido: servidores intermedios que entregan el sitio más rápido y lo protegen."),
    ("WAF", r"\bWAF\b", "Cortafuegos de aplicaciones web: filtra peticiones maliciosas antes de que lleguen al servidor."),
)
_GLOSSARY_RE = tuple((term, re.compile(pattern), meaning) for term, pattern, meaning in _GLOSSARY)


def _glossary_for(items: list[dict]) -> list[tuple[str, str]]:
    text = " ".join(
        str(f.get(k) or "") for f in items
        for k in ("title", "finding", "business_impact", "recommendation", "category")
    )
    return [(term, meaning) for term, rx, meaning in _GLOSSARY_RE if rx.search(text)]


def _report_css():
    """Hoja del informe imprimible, incrustada (WeasyPrint no pide archivos externos).
    Es un archivo propio del paquete, no contenido de usuario."""
    from markupsafe import Markup  # noqa: PLC0415

    try:
        return Markup((_BASE_DIR / "static" / "report.css").read_text(encoding="utf-8"))
    except OSError:
        return Markup("")


@lru_cache(maxsize=1)
def pdf_available() -> bool:
    """WeasyPrint necesita librerías del sistema (Pango/GTK). En el contenedor de
    despliegue están instaladas; en un equipo sin ellas el PDF se genera desde el
    navegador («Imprimir» → «Guardar como PDF») y no se ofrece la descarga directa."""
    try:
        import weasyprint  # noqa: F401, PLC0415
    except (ImportError, OSError):
        return False
    return True


def _score_rules() -> dict:
    """Parámetros reales de la fórmula (weights.yaml) para explicarla sin copiarlos a mano."""
    from idata_sentinel.scoring.risk_engine import _load_weights  # noqa: PLC0415

    w = _load_weights()
    return {"weights": w["severity_weights"], "decay": w.get("accumulation_decay", 1.0),
            "caps": w.get("severity_caps") or {}, "levels": custom_score.PRIORITY_LEVELS}


def _current_priorities(store: ScanStore) -> dict:
    saved = store.get_priorities()
    return custom_score.complete(saved["priorities"] if saved else None)


def _decorate_groups(groups: list[dict], priorities: dict) -> None:
    """Añade a cada grupo su aspecto y la prioridad del usuario. Solo presentación:
    la severidad técnica del hallazgo no cambia."""
    for g in groups:
        key = custom_score.aspect_of(g["items"][0])
        level = priorities.get(key, custom_score.DEFAULT_LEVEL)
        g["aspect_key"] = key
        g["aspect_label"] = custom_score.aspect_label(key)
        g["priority_level"] = level
        g["priority_label"] = custom_score.LEVEL_LABEL[level]


def create_app(
    *,
    store: ScanStore | None = None,
    token: str | None = None,
    accounts: AccountStore | None = None,
    with_scheduler: bool = False,
    scheduler_poll_seconds: float = 3600.0,
    https: bool | None = None,
    registration: str | None = None,
) -> FastAPI:
    """Factory: recibir el almacén por parámetro mantiene los tests aislados.

    `store` es la base **principal** (la de la primera cuenta administradora).
    Cada cuenta adicional tiene su propio archivo; ver `storage/accounts.py`.
    `token` se acepta por compatibilidad y se ignora: el token único compartido
    fue reemplazado por cuentas individuales.

    `with_scheduler` levanta el monitoreo dentro de este mismo proceso. Es lo que
    permite desplegar en un solo servicio: un volumen persistente se monta en un
    único servicio, así que web y worker separados no podrían compartir la base
    SQLite. Con Postgres gestionado se vuelve a separar en dos servicios.
    """
    del token  # reemplazado por cuentas de usuario
    app = FastAPI(
        title="IDATA Sentinel",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,  # el esquema de la API no se publica sin autenticación
        lifespan=_lifespan_with_scheduler(scheduler_poll_seconds) if with_scheduler else None,
    )
    app.mount("/static", StaticFiles(directory=_BASE_DIR / "static"), name="static")
    templates = Jinja2Templates(directory=str(_BASE_DIR / "templates"))
    # Escapado de HTML siempre activo (además del bloque autoescape de cada plantilla).
    templates.env.autoescape = True
    # Versión de los archivos estáticos: obliga al navegador a descargar el CSS/JS nuevo
    # cuando cambian, en lugar de mezclar HTML nuevo con una copia antigua en caché.
    templates.env.globals["asset_v"] = _asset_version()
    templates.env.globals["glossary_key"] = glossary_key_for
    templates.env.globals["score_rules"] = _score_rules()
    templates.env.globals["report_css"] = _report_css

    main_store = store or ScanStore(DEFAULT_DB_PATH)
    using_pg = bool(pg_database_url())
    if using_pg:
        # Modo PostgreSQL/Supabase: el almacén principal es el de la cuenta dueña de
        # la base principal (la primera administradora), filtrado por su id.
        owner_cache: dict[str, int] = {}

        def _main_owner() -> int | None:
            if "id" not in owner_cache:  # no cambia una vez creada la primera cuenta
                owner = app.state.accounts.main_store_owner()
                if owner is None:
                    return None
                owner_cache["id"] = owner.id
            return owner_cache["id"]
        main_store = ScanStore(main_store.path, cipher=main_store.cipher, owner=_main_owner)
    else:
        restrict_permissions(main_store.path)
    app.state.main_store = main_store
    app.state.accounts = accounts or AccountStore(accounts_path_for(main_store.path))
    #: Créditos en la misma base de cuentas. Al arrancar no hay ningún trabajo en
    #: curso, así que toda reserva abierta es de una operación interrumpida: se devuelve.
    app.state.credits = CreditStore(app.state.accounts.path)
    app.state.credits.release_stale()
    app.state.domains = DomainVerifications(app.state.accounts.path)

    def tier_problem(user: User, feature: str) -> str | None:
        """Operación reservada a ciertos niveles. Solo actúa con el interruptor de
        restricciones encendido; el rol admin siempre puede (lo decide `allowed`)."""
        credits = app.state.credits
        if not credits.restrictions_enforced() or credits.allowed(user.id, feature):
            return None
        return (f"{CREDIT_FEATURES.get(feature, feature)} está disponible en el nivel Premium. "
                "Pide a la administración de IDATA que revise tu nivel de cuenta.")

    def audit_domain_problem(user: User, target: str, allowed_domains: str) -> str | None:
        """Auditoría autorizada: el sitio y todo el alcance declarado deben estar
        verificados por esta misma cuenta. Se exige SIEMPRE (aunque las restricciones por
        nivel estén apagadas): auditar un sitio ajeno no puede depender de un interruptor."""
        if user.is_admin:
            return None
        hosts = {_host_of(target).split(":")[0]} | {
            d.strip().lower() for d in allowed_domains.replace("\n", ",").split(",") if d.strip()}
        missing = sorted(app.state.domains.unverified(user.id, hosts))
        if missing:
            return ("Para una auditoría autorizada debes verificar la propiedad de: " + ", ".join(missing[:5]) +
                    ". Hazlo en «Verificar dominio» (Mi cuenta).")
        return None

    def meter(job: ScanJob, user_id: int | None, *, kind: str) -> ScanJob:
        """Cotiza el análisis y deja que `_run_job` anote su consumo real. Con el cobro
        encendido además RESERVA el costo (lanza CreditError si no alcanza el saldo o
        se supera un límite); al terminar se cobra, y si falla o se interrumpe se devuelve."""
        credits = app.state.credits
        modules = _resolve_modules(job.modules) or list(SCAN_MODULES)
        modules = [m for m in modules if m in SCAN_MODULES]
        job.kind = kind
        job.quoted_cost = credits.quote(mode=job.mode, modules=modules, rescan=kind == "rescan").total
        if user_id is not None and credits.enforced():
            hold = credits.reserve(user_id, job.quoted_cost, operation=kind, idem_key=f"job:{job.id}",
                                   ref=job.target[:200])

            def settle(outcome: str) -> None:
                if outcome == "done":
                    credits.capture(hold.id)
                else:
                    credits.release(hold.id, reason="el análisis no se completó")
            job.settle = settle

        def sink(**data) -> None:
            credits.record_metric(user_id=user_id, kind=kind, mode=job.mode, modules=modules,
                                  quoted_cost=job.quoted_cost, **data)
        job.metrics_sink = sink
        return job
    app.state.meter = meter

    def credit_quotes() -> dict:
        """Costo de cada combinación del formulario de análisis (para mostrarlo antes de iniciar)."""
        options = {"all": list(SCAN_MODULES), "vuln": ["vuln_identification"], "assets": ["asset_inventory"],
                   "privacy": ["data_privacy"], "vuln,privacy": ["vuln_identification", "data_privacy"]}
        q = app.state.credits.quote
        return {"costs": {f"{mode}|{key}": q(mode=mode, modules=mods).total
                          for mode in ("passive", "audit") for key, mods in options.items()},
                "rescan_pct": app.state.credits.costs()["op:rescan_discount_pct"]["cost"],
                "compare_new": q(mode="passive", modules=list(SCAN_MODULES)).total,
                "enforced": app.state.credits.enforced()}
    templates.env.globals["credit_quotes"] = credit_quotes
    templates.env.globals["credit_balance"] = lambda user_id: app.state.credits.summary(user_id)["balance"]

    def _safe_summary(user_id: int) -> dict | None:
        """Resumen de créditos para mostrar; si falla, la página se muestra igual (sin datos de créditos)."""
        try:
            return app.state.credits.summary(user_id)
        except Exception:  # noqa: BLE001 - un fallo de créditos no debe tumbar la navegación
            logging.getLogger(__name__).exception("No se pudo leer el saldo de créditos")
            return None
    templates.env.globals["credit_summary"] = _safe_summary

    def _pending_accounts() -> int:
        try:
            return app.state.accounts.count_pending()
        except Exception:  # noqa: BLE001 - el contador nunca debe tumbar la página
            logging.getLogger(__name__).exception("No se pudo contar las cuentas pendientes")
            return 0
    templates.env.globals["pending_accounts"] = _pending_accounts

    async def notify_admins_new_account(user: User, base_url: str) -> None:
        """Correo a la administración cuando alguien se registra. Solo si el correo
        saliente (IDATA_SMTP_*) está configurado; un fallo nunca afecta el registro."""
        config = EmailConfig.from_env()
        if config is None or not config.sender:
            return
        recipients = await asyncio.to_thread(app.state.accounts.admin_emails)
        if not recipients:
            return
        pending = user.status == "pending"
        # La dirección del enlace NO sale de la petición: la cabecera Host la decide
        # quien se registra, y podría poner un sitio falso en el correo a la administración.
        del base_url
        public = os.environ.get(PUBLIC_URL_ENV, "").strip().rstrip("/")
        link = (public + "/admin/usuarios" if public.startswith(("https://", "http://"))
                else "Administración → Usuarios (/admin/usuarios) en IDATA Sentinel")
        message = EmailMessage()
        message["Subject"] = ("IDATA Sentinel — Nueva cuenta esperando aprobación" if pending
                              else "IDATA Sentinel — Nueva cuenta registrada")
        message["From"] = config.sender
        message["To"] = ", ".join(recipients)
        message.set_content(
            f"Se registró una cuenta nueva en IDATA Sentinel.\n\n"
            f"Correo: {user.email}\nNombre: {user.name or '—'}\n"
            f"Estado: {'pendiente de aprobación' if pending else 'activa'}\n\n"
            f"Revísala en: {link}\n\n— IDATA Sentinel")
        try:
            await asyncio.to_thread(EmailNotifier(config=config, recipient=message["To"])._smtp_send, message)
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).warning("No se pudo enviar el aviso de cuenta nueva a la administración")

    #: Almacenes por cuenta ya abiertos (id de cuenta -> ScanStore).
    app.state.user_stores: dict[int, ScanStore] = {}
    #: `app.state.store` siempre es el almacén de la cuenta de la petición en curso.
    app.state.store = _CurrentUserStore()
    app.state.jobs: dict[str, ScanJob] = {}
    #: Comparaciones con análisis en curso (solo para mostrar el progreso). El
    #: resultado no depende de esto: se calcula desde los análisis guardados.
    app.state.comparisons: dict[str, dict] = {}
    app.state.https = (os.environ.get(HTTPS_ENV, "").strip().lower() in {"1", "si", "sí", "true", "yes"}
                       if https is None else https)
    app.state.registration = (registration or os.environ.get(REGISTRATION_ENV, "") or "aprobacion").strip().lower()
    if app.state.registration not in ("aprobacion", "abierto", "cerrado"):
        app.state.registration = "aprobacion"
    #: Registro de seguridad: quién hizo qué (sin contraseñas ni tokens).
    audit = app.state.accounts.log

    setup_key = app.state.accounts.ensure_setup_key()
    #: Archivo con la clave de configuración inicial, junto a la base de datos: quien
    #: instaló el programa lo abre con el Bloc de notas. Se borra al crear la cuenta.
    setup_file = main_store.path.parent / SETUP_KEY_FILENAME
    # En una instalación local la cuenta se crea sin clave desde el mismo equipo
    # (ver setup_needs_key); el archivo solo hace falta cuando se publica con HTTPS.
    if setup_key and app.state.https:
        try:
            setup_file.write_text(
                "IDATA Sentinel — clave de configuración inicial\n\n"
                f"{setup_key}\n\n"
                "Cópiala en la página «Configuración inicial» para crear la cuenta administradora.\n"
                "Sirve una sola vez; este archivo se borra solo cuando la cuenta queda creada.\n",
                encoding="utf-8",
            )
            restrict_permissions(setup_file)
        except OSError:
            logger.warning("no se pudo escribir el archivo de la clave inicial")
    else:
        with suppress(OSError):
            setup_file.unlink()
    if setup_key:
        # Primera ejecución: sin cuentas todavía. La clave de un solo uso se
        # muestra solo en la consola del servidor (nunca en una página).
        print(
            "\n[IDATA Sentinel] Aún no hay cuentas. Crea la cuenta administradora en "
            "/configuracion-inicial con esta clave de un solo uso:\n"
            f"    {setup_key}\n", flush=True,
        )

    def store_for(user: User) -> ScanStore:
        """Almacén de datos de una cuenta, decidido por el servidor."""
        if user.db_file == MAIN_STORE:
            return main_store
        cached = app.state.user_stores.get(user.id)
        if cached is None and using_pg:
            cached = ScanStore(main_store.path, cipher=main_store.cipher, owner=user.id)
            app.state.user_stores[user.id] = cached
        if cached is None:
            path = user_store_path(main_store.path, user.db_file)
            cached = ScanStore(path, cipher=main_store.cipher)
            restrict_permissions(path)
            app.state.user_stores[user.id] = cached
        return cached

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else ""

    def is_secure(request: Request) -> bool:
        return bool(app.state.https) or request.url.scheme == "https"

    def set_session_cookie(response: Response, request: Request, token: str) -> None:
        response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax", secure=is_secure(request),
                            path="/", max_age=12 * 3600)

    def clear_session_cookie(response: Response, request: Request) -> None:
        response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="lax", secure=is_secure(request))

    async def require_auth(request: Request) -> None:
        """Toda ruta con datos depende de esto. Fija la cuenta y SU almacén para
        esta petición; sin sesión válida no hay almacén (falla cerrado)."""
        _CURRENT_STORE.set(None)
        _CURRENT_USER.set(None)
        session = app.state.accounts.get_session(request.cookies.get(SESSION_COOKIE))
        if session is None:
            if request.url.path.startswith("/api/"):
                raise HTTPException(status_code=401, detail="Inicia sesión para continuar.")
            # Había una cookie de sesión pero ya no vale (vencida o cerrada): se avisa y se borra.
            expired = bool(request.cookies.get(SESSION_COOKIE))
            headers = {"Set-Cookie": _expired_cookie_header(request)} if expired else {}
            if request.method not in ("GET", "HEAD"):
                # 303 y no 307: un 307 haría que el navegador reenviara el formulario
                # (con sus campos) a /ingresar, que lo rechazaría como «verificación fallida».
                raise HTTPException(status_code=303, headers={"Location": "/ingresar?aviso=vencida", **headers})
            target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            params = (["aviso=vencida"] if expired else []) + (
                [f"siguiente={quote(target, safe='')}"] if target != "/" else [])
            location = "/ingresar" + ("?" + "&".join(params) if params else "")
            raise HTTPException(status_code=307, headers={"Location": location, **headers})
        request.state.user = session.user
        request.state.session = session
        _CURRENT_USER.set(session.user)
        _CURRENT_STORE.set(store_for(session.user))

    def _expired_cookie_header(request: Request) -> str:
        tmp = Response()
        clear_session_cookie(tmp, request)
        return tmp.headers["set-cookie"]

    async def require_admin(request: Request, _: None = Depends(require_auth)) -> None:
        if not request.state.user.is_admin:
            # 404 y no 403: no se confirma que la ruta exista a quien no es administrador.
            raise HTTPException(status_code=404, detail="Página no encontrada")

    def current_user(request: Request) -> User:
        return request.state.user

    def same_origin(request: Request) -> bool:
        """El formulario se envió desde esta misma aplicación."""
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site not in ("same-origin", "none"):
            return False
        origin = request.headers.get("origin")
        if origin == "null":
            # Algunos navegadores envían "Origin: null" (p. ej. con políticas de referer
            # estrictas). Solo se acepta si el navegador confirma que es el mismo sitio.
            return fetch_site == "same-origin"
        if origin and urlparse(origin).netloc != request.headers.get("host", ""):
            return False
        return True

    def csrf_ok(request: Request, token: str) -> bool:
        """Token propio de la sesión + mismo origen. La cookie es SameSite=Lax, pero
        una acción que modifica datos no debe depender solo de eso."""
        session = getattr(request.state, "session", None)
        if session is None or not same_origin(request):
            return False
        return bool(token) and secrets.compare_digest(str(token), session.csrf_token)

    def pre_csrf_ok(request: Request, token: str) -> bool:
        """Formularios sin sesión (ingresar, registro…): cookie + campo iguales."""
        cookie = request.cookies.get(PRE_CSRF_COOKIE, "")
        return same_origin(request) and bool(cookie and token) and secrets.compare_digest(str(token), cookie)

    def auth_page(request: Request, page: str, *, status_code: int = 200, **ctx) -> Response:
        """Páginas de acceso (sin sesión). Emite una cookie anti-CSRF nueva por formulario."""
        pre = secrets.token_urlsafe(24)
        response = templates.TemplateResponse(request, "auth.html.jinja2", {
            "request": request, "page": page, "branding": load_branding(), "pre_csrf": pre,
            "csp_nonce": getattr(request.state, "csp_nonce", ""), "password_min": PASSWORD_MIN,
            "registration": app.state.registration, "error": None, "notice": None,
            # Solo se muestran en la configuración inicial (cuando aún no hay cuentas).
            "setup_file": SETUP_KEY_FILENAME, "setup_folder": main_store.path.resolve().parent.name, **ctx,
        }, status_code=status_code)
        response.set_cookie(PRE_CSRF_COOKIE, pre, httponly=True, samesite="strict", secure=is_secure(request),
                            path="/", max_age=3600)
        return response

    def owned_job(request: Request, job_id: str) -> ScanJob:
        job = app.state.jobs.get(job_id)
        # Un análisis de otra cuenta responde igual que uno inexistente.
        if job is None or job.owner_id != current_user(request).id:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        return job

    def scan_quota_problem(user: User, new_jobs: int = 1) -> str | None:
        """Límites contra abuso: análisis simultáneos y por hora."""
        now = time.time()
        for job_id, job in list(app.state.jobs.items()):
            # Limpieza: los trabajos terminados se olvidan tras 24 h (los resultados
            # guardados siguen en la base de la cuenta).
            if job.status != "running" and now - job.started_ts > JOB_RETENTION_SECONDS:
                app.state.jobs.pop(job_id, None)
        mine = [j for j in app.state.jobs.values() if j.owner_id == user.id]
        running_total = sum(1 for j in app.state.jobs.values() if j.status == "running")
        if sum(1 for j in mine if j.status == "running") + new_jobs > MAX_RUNNING_PER_USER:
            return (f"Ya tienes análisis en curso. Puedes tener hasta {MAX_RUNNING_PER_USER} a la vez: "
                    "espera a que terminen e inténtalo de nuevo.")
        if running_total + new_jobs > MAX_RUNNING_TOTAL:
            return "El servidor está procesando muchos análisis en este momento. Inténtalo en unos minutos."
        if app.state.accounts.count_attempts("scan", str(user.id), 3600) + new_jobs > MAX_SCANS_PER_HOUR:
            return f"Alcanzaste el máximo de {MAX_SCANS_PER_HOUR} análisis por hora. Inténtalo más tarde."
        return None

    def base_context(request: Request, **extra) -> dict:
        store_ = app.state.store
        targets = []
        for t in store_.active_targets()[:12]:
            grade = (store_.latest_scan(t) or _EMPTY).grade
            targets.append({
                "target": t,
                "short": _short_host(t),
                "color": grade_color(grade),
                "grade": grade,
            })
        return {
            "request": request,
            "branding": load_branding(),
            "auth_enabled": True,
            "user": current_user(request),
            "csp_nonce": getattr(request.state, "csp_nonce", ""),
            "targets": targets,
            "severity_color": severity_color,
            "severity_label": severity_label,
            "compliance_color": lambda s: _COMPLIANCE_COLORS.get(s, "#898781"),
            "compliance_label": lambda s: _COMPLIANCE_LABELS.get(s, s),
            "severity_legend": [(k, SEVERITY_LABELS[k], SEVERITY_COLORS[k]) for k in SEVERITY_ORDER],
            "grade_of": _grade_of,
            "csrf_token": request.state.session.csrf_token,
            # Indicador de actividad del encabezado: análisis en ejecución de ESTA cuenta.
            "running_jobs": sorted((j for j in app.state.jobs.values()
                                    if j.status == "running" and j.owner_id == current_user(request).id),
                                   key=lambda j: j.created_at, reverse=True),
            # Glosario y ayuda contextual: los abre app.js en un panel; sin JavaScript
            # cada término es un enlace a su ficha en /ayuda.
            "glossary_data": glossary_entries(),
            "help_data": help_topics(),
            **extra,
        }

    # -- acceso ------------------------------------------------------------

    def safe_next(raw: str) -> str:
        """Solo rutas locales: evita que `?siguiente=` redirija a otro sitio."""
        raw = (raw or "").strip()
        if not raw.startswith("/") or raw.startswith("//") or "\\" in raw or any(ord(c) < 32 for c in raw):
            return "/"
        return raw[:2048]

    def start_session(request: Request, user: User, location: str) -> Response:
        # Siempre un token nuevo al iniciar sesión (evita fijación de sesión); el
        # anterior, si lo había, se elimina.
        app.state.accounts.delete_session(request.cookies.get(SESSION_COOKIE))
        token = app.state.accounts.create_session(user.id)
        response = RedirectResponse(location, status_code=303)
        set_session_cookie(response, request, token)
        response.delete_cookie(PRE_CSRF_COOKIE, path="/")
        return response

    def render_landing(request: Request) -> Response:
        """Página pública de presentación. No muestra datos de ninguna cuenta."""
        return templates.TemplateResponse(request, "landing.html.jinja2", {
            "request": request, "branding": load_branding(), "registration": app.state.registration,
            "csp_nonce": getattr(request.state, "csp_nonce", ""), "year": time.strftime("%Y"),
        })

    @app.get("/sentinel", response_class=HTMLResponse)
    async def landing_page(request: Request):
        # Permite ver la presentación también con la sesión iniciada.
        return render_landing(request)

    @app.get("/acceso")
    async def access_legacy():
        return RedirectResponse("/ingresar", status_code=307)

    @app.post("/acceso")
    async def access_legacy_post():
        return RedirectResponse("/ingresar", status_code=303)

    @app.get("/ingresar", response_class=HTMLResponse)
    async def login_form(request: Request, siguiente: str = "", aviso: str = ""):
        if not app.state.accounts.count_users():
            return RedirectResponse("/configuracion-inicial", status_code=303)
        if app.state.accounts.get_session(request.cookies.get(SESSION_COOKIE)) is not None:
            return RedirectResponse(safe_next(siguiente), status_code=303)   # ya tiene sesión iniciada
        notice = {"salida": "Cerraste sesión.", "clave": "Contraseña actualizada. Ingresa con la nueva.",
                  "registro": "Solicitud registrada. Si los datos son válidos, quien administra la plataforma "
                              "activará la cuenta y podrás ingresar.",
                  "vencida": "Tu sesión terminó. Vuelve a ingresar."}.get(aviso)
        return auth_page(request, "login", next=safe_next(siguiente), notice=notice)

    @app.post("/ingresar")
    async def login_submit(request: Request, email: str = Form(""), password: str = Form(""),
                           siguiente: str = Form(""), form_token: str = Form("", alias="csrf_token")):
        ip = client_ip(request)
        nxt = safe_next(siguiente)
        if not pre_csrf_ok(request, form_token):
            return auth_page(request, "login", next=nxt, status_code=400,
                             error="La verificación de seguridad del formulario falló. Inténtalo de nuevo.")
        if app.state.accounts.count_attempts("login-ip", ip, 900) >= LOGIN_FAILS_PER_IP:
            audit("login_limitado", ip=ip)
            return auth_page(request, "login", next=nxt, status_code=429,
                             error="Demasiados intentos desde esta conexión. Espera 15 minutos.")
        user, reason = await asyncio.to_thread(app.state.accounts.authenticate, email[:300], password[:300])
        if user is None:
            app.state.accounts.record_attempt("login-ip", ip)
            known = app.state.accounts.get_user_by_email(email)
            audit("login_fallido", user_id=known.id if known else None, ip=ip,
                  detail=f"{reason} {mask_email(normalize_email(email) or '')}")
            message = "Correo o contraseña incorrectos. Tras varios intentos fallidos el acceso se bloquea temporalmente."
            if reason == "cuenta-pending":   # contraseña correcta: no revela nada a un tercero
                message = "Tu cuenta aún no ha sido activada por quien administra la plataforma."
            elif reason == "cuenta-disabled":
                message = "Esta cuenta está desactivada. Contacta a quien administra la plataforma."
            return auth_page(request, "login", next=nxt, status_code=401, error=message,
                             email=normalize_email(email) or "")
        audit("login", user_id=user.id, ip=ip)
        return start_session(request, user, nxt)

    @app.post("/salir")
    async def logout(request: Request, _: None = Depends(require_auth), csrf_token: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/?aviso=error-seguridad", status_code=303)
        app.state.accounts.delete_session(request.cookies.get(SESSION_COOKIE))
        audit("logout", user_id=current_user(request).id, ip=client_ip(request))
        response = RedirectResponse("/ingresar?aviso=salida", status_code=303)
        clear_session_cookie(response, request)
        return response

    @app.get("/registro", response_class=HTMLResponse)
    async def register_form(request: Request):
        if app.state.registration == "cerrado" or not app.state.accounts.count_users():
            return RedirectResponse("/ingresar", status_code=303)
        if app.state.accounts.get_session(request.cookies.get(SESSION_COOKIE)) is not None:
            return RedirectResponse("/", status_code=303)   # ya tiene sesión iniciada
        return auth_page(request, "register")

    @app.post("/registro")
    async def register_submit(request: Request, email: str = Form(""), name: str = Form(""),
                              password: str = Form(""), password2: str = Form(""),
                              acepto: str = Form(""), form_token: str = Form("", alias="csrf_token")):
        if app.state.registration == "cerrado" or not app.state.accounts.count_users():
            return RedirectResponse("/ingresar", status_code=303)
        ip = client_ip(request)

        def again(message: str, code: int = 400):
            return auth_page(request, "register", status_code=code, error=message,
                             email=(email or "")[:EMAIL_FIELD_MAX], name=(name or "")[:80])

        if not pre_csrf_ok(request, form_token):
            return again("La verificación de seguridad del formulario falló. Inténtalo de nuevo.")
        if app.state.accounts.count_attempts("registro-ip", ip, 3600) >= REGISTRATIONS_PER_IP:
            return again("Demasiadas solicitudes de registro desde esta conexión. Inténtalo en una hora.", 429)
        if password != password2:
            return again("Las contraseñas no coinciden.")
        if not acepto:
            return again("Debes aceptar que solo analizarás sitios propios o con autorización expresa.")
        app.state.accounts.record_attempt("registro-ip", ip)
        status = "active" if app.state.registration == "abierto" else "pending"
        try:
            user = await asyncio.to_thread(lambda: app.state.accounts.create_user(
                email=email[:300], password=password[:300], name=name, status=status))
        except AccountError as exc:
            if "No se pudo crear" in str(exc) and status == "pending":
                # Correo ya registrado: misma respuesta que un registro nuevo, para no
                # revelar qué correos tienen cuenta.
                audit("registro_duplicado", ip=ip, detail=mask_email(normalize_email(email) or ""))
                return RedirectResponse("/ingresar?aviso=registro", status_code=303)
            return again(str(exc))
        audit("registro", user_id=user.id, ip=ip, detail=status)
        # Aviso por correo a la administración, después de enviar la respuesta (no la retrasa).
        response = start_session(request, user, "/") if status == "active" else \
            RedirectResponse("/ingresar?aviso=registro", status_code=303)
        response.background = BackgroundTask(notify_admins_new_account, user, str(request.base_url))
        return response

    def setup_needs_key(request: Request) -> bool:
        """La clave de configuración solo se omite en una instalación local (sin
        HTTPS declarado) y cuando la petición llega desde el mismo equipo: ahí quien
        abre la página es quien instaló el programa. Publicada en Internet, se exige."""
        if app.state.https:
            return True
        # Detrás de un proxy en el mismo equipo (nginx, túnel…) toda petición llega
        # desde 127.0.0.1 aunque venga de Internet: si hay cabeceras de reenvío, se exige la clave.
        if any(h in request.headers for h in ("x-forwarded-for", "forwarded", "x-real-ip",
                                               "x-forwarded-host", "cf-connecting-ip")):
            return True
        try:
            return not ipaddress.ip_address(client_ip(request)).is_loopback
        except ValueError:
            return True

    @app.get("/configuracion-inicial", response_class=HTMLResponse)
    async def setup_form(request: Request):
        if app.state.accounts.count_users():
            return RedirectResponse("/ingresar", status_code=303)
        return auth_page(request, "setup", needs_key=setup_needs_key(request))

    @app.post("/configuracion-inicial")
    async def setup_submit(request: Request, setup_key: str = Form(""), email: str = Form(""),
                           name: str = Form(""), password: str = Form(""), password2: str = Form(""),
                           form_token: str = Form("", alias="csrf_token")):
        if app.state.accounts.count_users():
            return RedirectResponse("/ingresar", status_code=303)
        ip = client_ip(request)

        needs_key = setup_needs_key(request)

        def again(message: str, code: int = 400):
            return auth_page(request, "setup", status_code=code, error=message, needs_key=needs_key,
                             email=(email or "")[:EMAIL_FIELD_MAX], name=(name or "")[:80])

        if not pre_csrf_ok(request, form_token):
            return again("La verificación de seguridad del formulario falló. Inténtalo de nuevo.")
        if app.state.accounts.count_attempts("setup-ip", ip, 900) >= 10:
            return again("Demasiados intentos. Espera 15 minutos.", 429)
        if needs_key and not app.state.accounts.check_setup_key(setup_key.strip()[:200]):
            app.state.accounts.record_attempt("setup-ip", ip)
            audit("configuracion_inicial_fallida", ip=ip)
            return again(f"La clave no es correcta. Cópiala completa desde el archivo {SETUP_KEY_FILENAME}.", 401)
        if password != password2:
            return again("Las contraseñas no coinciden.")
        try:
            # La primera cuenta es administradora y recibe la base existente: los
            # análisis anteriores quedan asignados a ella sin mover ni borrar nada.
            user = await asyncio.to_thread(lambda: app.state.accounts.create_user(
                email=email[:300], password=password[:300], name=name, role="admin", status="active",
                main_store=True))
        except AccountError as exc:
            return again(str(exc))
        app.state.accounts.clear_setup_key()
        with suppress(OSError):
            setup_file.unlink()   # la clave ya no sirve: no se deja en disco
        audit("configuracion_inicial", user_id=user.id, ip=ip)
        return start_session(request, user, "/")

    @app.get("/restablecer", response_class=HTMLResponse)
    async def reset_form(request: Request, token: str = ""):
        user = app.state.accounts.reset_token_user(token)
        if user is None:
            return auth_page(request, "reset-invalid", status_code=400)
        return auth_page(request, "reset", reset_token=token, email=user.email)

    @app.post("/restablecer")
    async def reset_submit(request: Request, token: str = Form(""), password: str = Form(""),
                           password2: str = Form(""), form_token: str = Form("", alias="csrf_token")):
        user = app.state.accounts.reset_token_user(token)
        if user is None:
            return auth_page(request, "reset-invalid", status_code=400)

        def again(message: str):
            return auth_page(request, "reset", status_code=400, error=message, reset_token=token, email=user.email)

        if not pre_csrf_ok(request, form_token):
            return again("La verificación de seguridad del formulario falló. Inténtalo de nuevo.")
        if password != password2:
            return again("Las contraseñas no coinciden.")
        try:
            await asyncio.to_thread(app.state.accounts.consume_reset_token, token, password[:300])
        except AccountError as exc:
            return again(str(exc))
        audit("clave_restablecida", user_id=user.id, ip=client_ip(request))
        return RedirectResponse("/ingresar?aviso=clave", status_code=303)

    # -- cuenta propia y administración de cuentas --------------------------

    @app.get("/cuenta", response_class=HTMLResponse)
    async def account_view(request: Request, aviso: str = "", _: None = Depends(require_auth)):
        notice = {"clave": ("good", "Contraseña actualizada",
                            "Se cerraron las demás sesiones abiertas de tu cuenta."),
                  "error-seguridad": ("critical", "No se pudo completar la acción",
                                      "La verificación de seguridad del formulario falló. Recarga la página.")}.get(aviso)
        return templates.TemplateResponse(request, "account.html.jinja2", base_context(
            request, active="account", notice=notice, errors=[], password_min=PASSWORD_MIN,
            created_human=_human_date(datetime.fromtimestamp(current_user(request).created_at, timezone.utc).isoformat()),
            **_account_credits(current_user(request)),
        ))

    def _account_credits(user: User) -> dict:
        """Sección «Créditos» de Mi cuenta: solo lectura, siempre de la cuenta de la sesión."""
        credits = app.state.credits
        q = credits.quote
        price_list = [
            ("Análisis básico (solo seguridad)", q(mode="passive", modules=["vuln_identification"]).total),
            ("Análisis completo", q(mode="passive", modules=list(SCAN_MODULES)).total),
            ("Auditoría autorizada completa", q(mode="audit", modules=list(SCAN_MODULES)).total),
            ("Reanálisis completo de un sitio ya analizado",
             q(mode="passive", modules=list(SCAN_MODULES), rescan=True).total),
            ("Comparar: cada sitio nuevo", q(mode="passive", modules=list(SCAN_MODULES)).total),
            # «Comparar un sitio ya analizado» e «Informe» no se cobran hoy: no se listan para
            # que la tabla no anuncie un precio que nunca se descuenta.
        ]
        kinds = {"scan": "Análisis", "rescan": "Reanálisis", "compare": "Comparación", "monitor": "Monitoreo"}
        outcomes = {"done": "Completado", "error": "Falló", "cancelled": "Interrumpido"}
        activity = [{"at_human": _human_date(datetime.fromtimestamp(m["at"], timezone.utc).isoformat()),
                     "kind": kinds.get(m["kind"], m["kind"]),
                     "mode": "Auditoría" if m["mode"] == "audit" else "Pasivo",
                     "outcome": outcomes.get(m["outcome"], m["outcome"]),
                     "cost": m["quoted_cost"] if m["outcome"] == "done" else 0}
                    for m in credits.metrics_history(user_id=user.id)]
        labels = dict(_LEDGER_LABELS, hold="Uso")
        # Excepciones vigentes de la cuenta, con aviso cuando faltan 7 días o menos.
        exceptions = [dict(o, label=(f"Permiso para {CREDIT_FEATURES.get(o['key'], o['key']).lower()}"
                                     if o["kind"] == "feature" else CREDIT_OVERRIDE_KINDS.get(o["kind"], o["kind"])),
                           expires_human=(_human_date(datetime.fromtimestamp(o["expires_at"], timezone.utc).isoformat())
                                          if o["expires_at"] else "Sin vencimiento"))
                      for o in credits.overrides(user.id) if o["active"]]
        features = [{"label": label, "allowed": credits.allowed(user.id, code)} for code, label in CREDIT_FEATURES.items()]
        return {"credit": credits.summary(user.id), "credit_enforced": credits.enforced(),
                "credit_restrictions": credits.restrictions_enforced(),
                "credit_prices": price_list, "credit_activity": activity, "credit_features": features,
                "credit_exceptions": exceptions,
                "credit_moves": [dict(r, kind_label=labels.get(r["kind"], r["kind"]),
                                      at_human=_human_date(datetime.fromtimestamp(r["at"], timezone.utc).isoformat()))
                                 for r in credits.history(user_id=user.id, limit=40)
                                 if r["kind"] not in ("capture", "exempt", "migration")][:20]}

    @app.post("/cuenta/clave")
    async def account_password(request: Request, _: None = Depends(require_auth), csrf_token: str = Form(""),
                               actual: str = Form(""), nueva: str = Form(""), nueva2: str = Form("")):
        user = current_user(request)
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/cuenta?aviso=error-seguridad", status_code=303)

        def again(message: str, code: int = 400):
            return templates.TemplateResponse(request, "account.html.jinja2", base_context(
                request, active="account", notice=None, errors=[message], password_min=PASSWORD_MIN,
                created_human=_human_date(datetime.fromtimestamp(user.created_at, timezone.utc).isoformat()),
                **_account_credits(user),
            ), status_code=code)

        if app.state.accounts.count_attempts("clave-usuario", str(user.id), 900) >= 10:
            return again("Demasiados intentos. Espera 15 minutos.", 429)
        if not await asyncio.to_thread(app.state.accounts.check_password, user.id, actual[:300]):
            app.state.accounts.record_attempt("clave-usuario", str(user.id))
            audit("cambio_clave_fallido", user_id=user.id, ip=client_ip(request))
            return again("La contraseña actual no es correcta.")
        if nueva != nueva2:
            return again("Las contraseñas nuevas no coinciden.")
        try:
            await asyncio.to_thread(app.state.accounts.set_password, user.id, nueva[:300])
        except AccountError as exc:
            return again(str(exc))
        audit("cambio_clave", user_id=user.id, ip=client_ip(request))
        # set_password cerró todas las sesiones; esta continúa con un token nuevo.
        return start_session(request, user, "/cuenta?aviso=clave")

    def _admin_page(request: Request, *, notice=None, reset_link: str = "", status_code: int = 200):
        users = app.state.accounts.list_users()
        rows = [{"id": u.id, "email": u.email, "name": u.name, "role": u.role, "status": u.status,
                 "credit": _safe_summary(u.id),
                 "is_self": u.id == current_user(request).id, "owns_main": u.db_file == MAIN_STORE,
                 "created_human": _human_date(datetime.fromtimestamp(u.created_at, timezone.utc).isoformat()),
                 "last_login_human": (_human_date(datetime.fromtimestamp(u.last_login_at, timezone.utc).isoformat())
                                      if u.last_login_at else "Nunca")} for u in users]
        return templates.TemplateResponse(request, "admin_users.html.jinja2", base_context(
            request, active="admin", users=rows, notice=notice, reset_link=reset_link,
            registration=app.state.registration,
        ), status_code=status_code)

    @app.get("/admin/usuarios", response_class=HTMLResponse)
    async def admin_users(request: Request, aviso: str = "", _: None = Depends(require_admin)):
        notice = {"actualizado": ("good", "Cuenta actualizada", "El cambio ya está vigente."),
                  "error-seguridad": ("critical", "No se pudo completar la acción",
                                      "La verificación de seguridad del formulario falló. Recarga la página."),
                  "propia": ("warn", "No se aplicó el cambio",
                             "No puedes desactivar tu propia cuenta de administración."),
                  "rol": ("good", "Rol actualizado",
                          "La cuenta debe volver a ingresar. Su nivel de créditos se ajustó al nuevo rol."),
                  "rol-propio": ("warn", "No se aplicó el cambio",
                                 "No puedes quitarte a ti misma el rol de administración."),
                  "ultimo-admin": ("warn", "No se aplicó el cambio",
                                   "Debe quedar al menos una cuenta de administración activa.")}.get(aviso)
        return _admin_page(request, notice=notice)

    @app.post("/admin/usuarios/{user_id}/rol")
    async def admin_set_role(request: Request, user_id: int, _: None = Depends(require_admin),
                             csrf_token: str = Form(""), rol: str = Form("")):
        """Rol (permisos) y nivel de créditos van separados, pero el nivel Administrador
        solo corresponde al rol administrador: al cambiar el rol se ajusta el nivel."""
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/usuarios?aviso=error-seguridad", status_code=303)
        accounts = app.state.accounts
        target = accounts.get_user(user_id)
        if target is None or rol not in ("user", "admin"):
            raise HTTPException(status_code=404, detail="Cuenta no encontrada")
        me = current_user(request)
        if target.role == rol:
            return RedirectResponse("/admin/usuarios?aviso=actualizado", status_code=303)
        if target.id == me.id:
            return RedirectResponse("/admin/usuarios?aviso=rol-propio", status_code=303)
        if rol == "user" and target.is_admin and target.is_active and accounts.count_admins() <= 1:
            return RedirectResponse("/admin/usuarios?aviso=ultimo-admin", status_code=303)
        credits = app.state.credits
        accounts.set_role(target.id, rol)
        plan_id = credits.role_plans().get(rol)
        if rol == "user":
            # Al quitar la administración se recupera el nivel que tenía antes (p. ej. Premium),
            # no el nivel por defecto: el cambio de rol no debe rebajar a nadie en silencio.
            # El historial guarda los nombres de los niveles.
            by_name = {p["name"]: p for p in credits.plans()}
            for change in credits.tier_changes(target.id, limit=50):
                was = by_name.get(change.get("from_plan"))
                now_plan = by_name.get(change.get("to_plan"))
                if now_plan and now_plan["refill_mode"] == "unlimited":
                    if was and was["refill_mode"] != "unlimited":
                        plan_id = was["id"]
                    break
        try:
            if plan_id is not None:
                credits.set_user_plan(target.id, plan_id, actor_id=me.id,
                                      reason=f"Cambio de rol a {'administración' if rol == 'admin' else 'usuario'}")
        except CreditError:
            accounts.set_role(target.id, target.role)  # sin nivel coherente no se cambia el rol
            logging.getLogger(__name__).exception("No se pudo ajustar el nivel al cambiar el rol")
            return RedirectResponse("/admin/usuarios?aviso=error-seguridad", status_code=303)
        audit("cuenta_rol_cambiado", user_id=me.id, ip=client_ip(request),
              detail=f"cuenta {target.id}: {target.role} -> {rol}")
        return RedirectResponse("/admin/usuarios?aviso=rol", status_code=303)

    @app.post("/admin/usuarios/{user_id}/estado")
    async def admin_set_status(request: Request, user_id: int, _: None = Depends(require_admin),
                               csrf_token: str = Form(""), estado: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/usuarios?aviso=error-seguridad", status_code=303)
        target = app.state.accounts.get_user(user_id)
        if target is None or estado not in ("active", "disabled"):
            raise HTTPException(status_code=404, detail="Cuenta no encontrada")
        if target.id == current_user(request).id:
            return RedirectResponse("/admin/usuarios?aviso=propia", status_code=303)
        app.state.accounts.set_status(target.id, estado)
        audit(f"cuenta_{'activada' if estado == 'active' else 'desactivada'}", user_id=current_user(request).id,
              ip=client_ip(request), detail=f"cuenta {target.id}")
        return RedirectResponse("/admin/usuarios?aviso=actualizado", status_code=303)

    @app.post("/admin/usuarios/{user_id}/restablecer", response_class=HTMLResponse)
    async def admin_reset_link(request: Request, user_id: int, _: None = Depends(require_admin),
                               csrf_token: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/usuarios?aviso=error-seguridad", status_code=303)
        target = app.state.accounts.get_user(user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="Cuenta no encontrada")
        token = app.state.accounts.create_reset_token(target.id)
        audit("enlace_restablecimiento", user_id=current_user(request).id, ip=client_ip(request),
              detail=f"cuenta {target.id}")
        public = os.environ.get(PUBLIC_URL_ENV, "").strip().rstrip("/")
        base = public if public.startswith(("https://", "http://")) else str(request.base_url).rstrip("/")
        link = f"{base}/restablecer?token={token}"
        # El enlace se muestra una sola vez y no se guarda en texto plano.
        return _admin_page(request, reset_link=link, notice=("good", "Enlace de restablecimiento creado",
                           f"Entrégalo por un canal seguro a {target.email}. Vence en 1 hora y sirve una sola vez."))

    # -- créditos y niveles (administración) --------------------------------
    # Solo administración (rol admin), con CSRF y registro en la auditoría. Los
    # niveles de cuenta nunca dan acceso a estas rutas: lo decide `require_admin`.

    _CREDIT_NOTICES = {
        "otorgado": ("good", "Movimiento registrado", "El saldo ya está actualizado."),
        "nivel-usuario": ("good", "Nivel de cuenta cambiado",
                          "El saldo se conservó y el cambio quedó en el historial de niveles."),
        "costos": ("good", "Costos actualizados", "Los nuevos costos se aplican a las próximas operaciones."),
        "nivel": ("good", "Nivel guardado", "Los nuevos parámetros ya están vigentes."),
        "roles": ("good", "Niveles por rol actualizados", "Se aplican a las cuentas nuevas."),
        "interruptores": ("good", "Interruptores guardados", "El cambio ya rige para todas las cuentas."),
        "excepcion": ("good", "Excepción creada", "Quedó registrada con su motivo y vencimiento."),
        "revocada": ("good", "Excepción revocada", "La cuenta vuelve a sus condiciones normales."),
        "error-seguridad": ("critical", "No se pudo completar la acción",
                            "La verificación de seguridad del formulario falló. Recarga la página."),
    }

    def _int_field(raw, *, optional: bool = False) -> int | None:
        raw = str(raw or "").strip()
        if not raw and optional:
            return None
        if not re.fullmatch(r"-?[0-9]{1,9}", raw):
            raise CreditError("Ingresa un número entero válido.")
        return int(raw)

    def _when(ts) -> str:
        return _human_date(datetime.fromtimestamp(ts, timezone.utc).isoformat()) if ts else "—"

    def _credits_page(request: Request, *, notice=None, status_code: int = 200,
                      usuario: int | None = None, tipo: str = ""):
        credits = app.state.credits
        users = app.state.accounts.list_users()
        overview = credits.overview([u.id for u in users])
        names = {u.id: u.email for u in users}
        by_id = {u.id: u for u in users}
        history = [dict(r, who=names.get(r["user_id"], f"cuenta {r['user_id']}"),
                        by=names.get(r["actor_id"], "Sistema") if r["actor_id"] else "Sistema",
                        kind_label=_LEDGER_LABELS.get(r["kind"], r["kind"]), at_human=_when(r["at"]))
                   for r in credits.history(user_id=usuario, kind=tipo if tipo in _LEDGER_LABELS else "", limit=100)]
        tier_changes = [dict(r, who=names.get(r["user_id"], f"cuenta {r['user_id']}"),
                             by=names.get(r["actor_id"], "Sistema") if r["actor_id"] else "Sistema",
                             at_human=_when(r["at"])) for r in credits.tier_changes(usuario, limit=50)]
        overrides = [dict(o, who=names.get(o["user_id"], f"cuenta {o['user_id']}"),
                          by=names.get(o["actor_id"], "Sistema") if o["actor_id"] else "Sistema",
                          created_human=_when(o["created_at"]),
                          expires_human=_when(o["expires_at"]) if o["expires_at"] else "Sin vencimiento",
                          label=(f"Permitir {CREDIT_FEATURES.get(o['key'], o['key']).lower()}" if o["kind"] == "feature"
                                 else f"{CREDIT_OVERRIDE_KINDS.get(o['kind'], o['kind'])}: {o['value']}"))
                     for o in credits.overrides()]
        stats = credits.stats()
        # Impacto de la restricción por nivel: quién perdería «Comparar» si se activa hoy.
        impact = []
        for c in credits.compare_users():
            u = by_id.get(c["user_id"])
            if u is not None and not credits.allowed(u.id, "compare"):
                impact.append({"email": u.email, "n": c["n"], "last": _when(c["last"])})
        for op in stats["by_op"]:
            op["label"] = _OPERATION_LABELS.get(op["operation"], op["operation"])
        stats["top"] = [dict(t, who=names.get(t["user_id"], f"cuenta {t['user_id']}")) for t in stats["top"]]
        return templates.TemplateResponse(request, "admin_credits.html.jinja2", base_context(
            request, active="credits", notice=notice, enforced=credits.enforced(),
            restrictions=credits.restrictions_enforced(),
            rows=[{"user": u, **overview["users"][u.id]} for u in users], overview=overview, stats=stats,
            plans=credits.plans(), role_plans=credits.role_plans(), costs=credits.costs(), history=history,
            tier_changes=tier_changes, overrides=overrides, impact=impact,
            filter_user=usuario, filter_kind=tipo, kind_labels=_LEDGER_LABELS,
            features=CREDIT_FEATURES, override_kinds=CREDIT_OVERRIDE_KINDS, refill_modes=CREDIT_REFILL_MODES,
            weekdays=CREDIT_WEEKDAYS, module_stats=credits.metrics_summary(),
        ), status_code=status_code)

    def _credits_error(request: Request, message: str):
        return _credits_page(request, notice=("critical", "No se aplicó el cambio", message), status_code=400)

    def _credit_target(user_id: int) -> User:
        target = app.state.accounts.get_user(user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="Cuenta no encontrada")
        return target

    @app.get("/admin/creditos", response_class=HTMLResponse)
    async def admin_credits(request: Request, aviso: str = "", usuario: int | None = Query(None, ge=1),
                            tipo: str = Query("", max_length=20), _: None = Depends(require_admin)):
        return _credits_page(request, notice=_CREDIT_NOTICES.get(aviso), usuario=usuario, tipo=tipo)

    @app.post("/admin/creditos/usuario/{user_id}/otorgar")
    async def admin_credits_grant(request: Request, user_id: int, _: None = Depends(require_admin),
                                  csrf_token: str = Form(""), cantidad: str = Form(""),
                                  tipo: str = Form("grant"), motivo: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        target = _credit_target(user_id)
        admin = current_user(request)
        try:
            amount = _int_field(cantidad)
            if tipo == "remove":
                amount, kind = -abs(amount), "adjust"
            else:
                kind = "grant"
            app.state.credits.grant(target.id, amount, actor_id=admin.id, reason=motivo[:300], kind=kind)
        except CreditError as exc:
            return _credits_error(request, str(exc))
        audit("creditos_movimiento", user_id=admin.id, ip=client_ip(request),
              detail=f"cuenta {target.id}: {amount:+d}")
        return RedirectResponse("/admin/creditos?aviso=otorgado", status_code=303)

    @app.post("/admin/creditos/usuario/{user_id}/nivel")
    async def admin_credits_user_plan(request: Request, user_id: int, _: None = Depends(require_admin),
                                      csrf_token: str = Form(""), nivel: str = Form(""), motivo: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        target = _credit_target(user_id)
        admin = current_user(request)
        try:
            app.state.credits.set_user_plan(target.id, _int_field(nivel), actor_id=admin.id, reason=motivo[:300])
        except CreditError as exc:
            return _credits_error(request, str(exc))
        audit("creditos_nivel_usuario", user_id=admin.id, ip=client_ip(request),
              detail=f"cuenta {target.id}: nivel {nivel}")
        return RedirectResponse("/admin/creditos?aviso=nivel-usuario", status_code=303)

    @app.post("/admin/creditos/usuario/{user_id}/excepcion")
    async def admin_credits_override(request: Request, user_id: int, _: None = Depends(require_admin),
                                     csrf_token: str = Form(""), tipo: str = Form(""), operacion: str = Form(""),
                                     valor: str = Form("1"), dias: str = Form(""), motivo: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        target = _credit_target(user_id)
        admin = current_user(request)
        try:
            value = 1 if tipo == "feature" else _int_field(valor)
            oid = app.state.credits.add_override(target.id, kind=tipo, key=operacion, value=value, reason=motivo,
                                                 actor_id=admin.id, days=_int_field(dias, optional=True))
        except CreditError as exc:
            return _credits_error(request, str(exc))
        audit("creditos_excepcion", user_id=admin.id, ip=client_ip(request),
              detail=f"cuenta {target.id}: excepción {oid} ({tipo} {operacion})".strip())
        return RedirectResponse("/admin/creditos?aviso=excepcion", status_code=303)

    @app.post("/admin/creditos/excepcion/{override_id}/revocar")
    async def admin_credits_override_revoke(request: Request, override_id: int, _: None = Depends(require_admin),
                                            csrf_token: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        admin = current_user(request)
        if not app.state.credits.revoke_override(override_id, actor_id=admin.id):
            raise HTTPException(status_code=404, detail="Excepción no encontrada")
        audit("creditos_excepcion_revocada", user_id=admin.id, ip=client_ip(request), detail=f"excepción {override_id}")
        return RedirectResponse("/admin/creditos?aviso=revocada", status_code=303)

    @app.post("/admin/creditos/costos")
    async def admin_credits_costs(request: Request, _: None = Depends(require_admin)):
        form = await request.form()
        if not csrf_ok(request, str(form.get("csrf_token", ""))):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        admin = current_user(request)
        changed = []
        try:
            for code, row in app.state.credits.costs().items():
                raw = form.get(f"costo:{code}")
                if raw is None:
                    continue
                value = _int_field(raw)
                if value != row["cost"]:
                    app.state.credits.set_cost(code, value, actor_id=admin.id)
                    changed.append(f"{code}={value}")
        except CreditError as exc:
            return _credits_error(request, str(exc))
        if changed:
            audit("creditos_costos", user_id=admin.id, ip=client_ip(request), detail=", ".join(changed)[:500])
        return RedirectResponse("/admin/creditos?aviso=costos#costos", status_code=303)

    @app.post("/admin/creditos/niveles")
    async def admin_credits_plan(request: Request, _: None = Depends(require_admin)):
        form = await request.form()
        if not csrf_ok(request, str(form.get("csrf_token", ""))):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        g = lambda k, d="": str(form.get(k, d))  # noqa: E731
        try:
            plan_id = _int_field(g("nivel_id"), optional=True)
            current = next((p for p in app.state.credits.plans() if p["id"] == plan_id), None) if plan_id else None
            mode = current["refill_mode"] if current and current["code"] else g("recarga", "weekly_reset")
            hours = _int_field(g("intervalo_min", "60"))
            plan_id = app.state.credits.save_plan(
                plan_id=plan_id, name=g("nombre"), cap=_int_field(g("tope", "0")), refill_mode=mode,
                refill_amount=_int_field(g("cantidad", "0")),
                refill_interval_s=(hours or 0) * 60 if mode == "hourly_regen" else 7 * 86400,
                renewal_weekday=_int_field(g("dia", "0")), renewal_time=g("hora", "00:00"),
                daily_limit=_int_field(g("diario"), optional=True), weekly_limit=_int_field(g("semanal"), optional=True),
                monthly_limit=_int_field(g("mensual"), optional=True),
                max_concurrent=_int_field(g("simultaneas"), optional=True),
                features=tuple(f for f in form.getlist("operaciones") if f in CREDIT_FEATURES),
            )
        except CreditError as exc:
            return _credits_error(request, str(exc))
        audit("creditos_nivel", user_id=current_user(request).id, ip=client_ip(request), detail=f"nivel {plan_id}")
        return RedirectResponse("/admin/creditos?aviso=nivel#niveles", status_code=303)

    @app.post("/admin/creditos/roles")
    async def admin_credits_roles(request: Request, _: None = Depends(require_admin), csrf_token: str = Form(""),
                                  user: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        try:
            app.state.credits.set_role_plan("user", _int_field(user))
        except CreditError as exc:
            return _credits_error(request, str(exc))
        audit("creditos_roles", user_id=current_user(request).id, ip=client_ip(request), detail=f"user={user}")
        return RedirectResponse("/admin/creditos?aviso=roles#niveles", status_code=303)

    @app.post("/admin/creditos/interruptores")
    async def admin_credits_switches(request: Request, _: None = Depends(require_admin), csrf_token: str = Form(""),
                                     cobro: str = Form(""), restricciones: str = Form("")):
        """Casillas marcadas = encendido. Lo decide solo la administración y queda auditado."""
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/admin/creditos?aviso=error-seguridad", status_code=303)
        credits = app.state.credits
        credits.set_switch("credits_enforced", cobro == "1")
        credits.set_switch("tier_restrictions_enforced", restricciones == "1")
        audit("creditos_interruptores", user_id=current_user(request).id, ip=client_ip(request),
              detail=f"cobro={'si' if cobro == '1' else 'no'} restricciones={'si' if restricciones == '1' else 'no'}")
        return RedirectResponse("/admin/creditos?aviso=interruptores", status_code=303)

    # -- verificación de dominios (auditoría autorizada) ---------------------

    _DOMAIN_NOTICES = {
        "solicitado": ("good", "Código generado", "Publícalo con uno de los dos métodos y luego pulsa «Comprobar»."),
        "verificado": ("good", "Dominio verificado", "La verificación vale 90 días."),
        "revocado": ("good", "Verificación revocada", "El dominio ya no cuenta como verificado."),
        "error-seguridad": ("critical", "No se pudo completar la acción",
                            "La verificación de seguridad del formulario falló. Recarga la página."),
    }

    def _domains_page(request: Request, *, notice=None, status_code: int = 200):
        user = current_user(request)
        rows = [dict(v, verified_human=_when(v["verified_at"]), expires_human=_when(v["expires_at"]))
                for v in app.state.domains.list(user.id)]
        return templates.TemplateResponse(request, "domain_verify.html.jinja2", base_context(
            request, active="account", notice=notice, domains=rows, txt_prefix=domain_verify.TXT_PREFIX,
            well_known=domain_verify.WELL_KNOWN_PATH, valid_days=domain_verify.VALID_DAYS,
        ), status_code=status_code)

    @app.get("/verificar-dominio", response_class=HTMLResponse)
    async def domains_view(request: Request, aviso: str = "", _: None = Depends(require_auth)):
        return _domains_page(request, notice=_DOMAIN_NOTICES.get(aviso))

    @app.post("/verificar-dominio")
    async def domains_request(request: Request, _: None = Depends(require_auth), csrf_token: str = Form(""),
                              dominio: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/verificar-dominio?aviso=error-seguridad", status_code=303)
        user = current_user(request)
        if len(app.state.domains.list(user.id)) >= 50:
            return _domains_page(request, notice=("critical", "No se agregó", "Alcanzaste el máximo de 50 dominios."),
                                 status_code=400)
        try:
            app.state.domains.request(user.id, dominio[:300])
        except ValueError as exc:
            return _domains_page(request, notice=("critical", "No se agregó el dominio", str(exc)), status_code=400)
        return RedirectResponse("/verificar-dominio?aviso=solicitado", status_code=303)

    @app.post("/verificar-dominio/{vid}/comprobar")
    async def domains_check(request: Request, vid: int, _: None = Depends(require_auth), csrf_token: str = Form(""),
                            metodo: str = Form("dns")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/verificar-dominio?aviso=error-seguridad", status_code=303)
        user = current_user(request)
        v = app.state.domains.get(user.id, vid)  # solo los de esta cuenta
        if v is None or metodo not in ("dns", "file"):
            raise HTTPException(status_code=404, detail="Verificación no encontrada")
        if app.state.accounts.count_attempts("verificacion-dominio", str(user.id), 3600) >= 20:
            return _domains_page(request, notice=("critical", "Demasiados intentos",
                                                  "Espera una hora antes de volver a comprobar."), status_code=429)
        app.state.accounts.record_attempt("verificacion-dominio", str(user.id))
        try:
            ok, message = await (domain_verify.check_dns(v["domain"], v["token"]) if metodo == "dns"
                                 else domain_verify.check_file(v["domain"], v["token"]))
        except Exception:  # noqa: BLE001 — el detalle queda en el registro, no en pantalla
            logger.exception("verificación de dominio %s falló", vid)
            ok, message = False, "No se pudo completar la comprobación. Inténtalo más tarde."
        app.state.domains.record_check(user.id, vid, ok=ok, method=metodo, message=message)
        audit("dominio_verificado" if ok else "dominio_verificacion_fallida", user_id=user.id, ip=client_ip(request),
              detail=f"verificación {vid} ({metodo})")
        if ok:
            return RedirectResponse("/verificar-dominio?aviso=verificado", status_code=303)
        return _domains_page(request, notice=("warn", "Aún no se pudo verificar", message), status_code=400)

    @app.post("/verificar-dominio/{vid}/revocar")
    async def domains_revoke(request: Request, vid: int, _: None = Depends(require_auth), csrf_token: str = Form("")):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/verificar-dominio?aviso=error-seguridad", status_code=303)
        user = current_user(request)
        if not app.state.domains.revoke(user.id, vid):
            raise HTTPException(status_code=404, detail="Verificación no encontrada")
        audit("dominio_revocado", user_id=user.id, ip=client_ip(request), detail=f"verificación {vid}")
        return RedirectResponse("/verificar-dominio?aviso=revocado", status_code=303)

    # -- panel -------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request, aviso: str = "", objetivo: str = ""):
        # Portada: sin sesión válida se muestra la página de presentación (pública,
        # sin datos de cuentas); con sesión, el panel de esa cuenta.
        try:
            await require_auth(request)
        except HTTPException:
            response = render_landing(request)
            if request.cookies.get(SESSION_COOKIE):   # cookie de una sesión vencida: se borra
                clear_session_cookie(response, request)
            return response
        store_ = app.state.store
        overview, kpis = _build_overview(store_)
        me = current_user(request).id
        jobs = sorted((j for j in app.state.jobs.values() if j.owner_id == me),
                      key=lambda j: j.created_at, reverse=True)
        return templates.TemplateResponse(
            request, "dashboard.html.jinja2",
            base_context(
                request, active="dashboard", overview=overview, kpis=kpis,
                notice=_notice(store_, aviso, objetivo),
                archived=[{"target": t, "host": _host_of(t), "archived_human": _human_date(at)}
                          for t, at in store_.archived_targets()],
                monitors=store_.list_monitors(),
                attention_targets=sorted(
                    (r for r in overview if r["counts"]["critical"] or r["counts"]["high"]),
                    key=lambda r: (-r["counts"]["critical"], -r["counts"]["high"], r["score"]),
                )[:6],
                jobs=jobs[:8],
                jobs_running=sum(1 for j in jobs if j.status == "running"),
            ),
        )

    @app.get("/nuevo", response_class=HTMLResponse)
    async def new_scan(request: Request, target: str = "", _: None = Depends(require_auth)):
        # «Volver a analizar» llega con el objetivo precargado. Solo rellena el campo:
        # el tipo de análisis y la autorización se vuelven a elegir y validar.
        return templates.TemplateResponse(
            request, "new_scan.html.jinja2",
            base_context(
                request, active="new", form={"target": target[:2048]} if target else {}, error=None,
                rescan=bool(target),
                modules_help=[
                    {"label": m.label, "tagline": m.tagline, "color": color}
                    for m, color in zip(all_modules(), ("#3987e5", "#1baf7a", "#fab219", "#9085e9"))
                ],
            ),
        )

    @app.post("/escanear")
    async def start_scan(
        request: Request,
        _: None = Depends(require_auth),
        target: str = Form(...),
        mode: str = Form("passive"),
        modules: str = Form("all"),
        rate_limit: str = Form("2.0"),
        authorized_by: str = Form(""),
        contract: str = Form(""),
        allowed_domains: str = Form(""),
        i_have_authorization: str = Form(""),
        record: str = Form(""),
        csrf_token: str = Form(""),
    ):
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/?aviso=error-seguridad", status_code=303)
        error = (_validate_scan_form(target, mode, i_have_authorization, authorized_by, contract)
                 or (tier_problem(current_user(request), "audit") if mode == "audit" else None)
                 or (audit_domain_problem(current_user(request), target, allowed_domains) if mode == "audit" else None)
                 or scan_quota_problem(current_user(request)))

        def form_error(message: str):
            return templates.TemplateResponse(
                request, "new_scan.html.jinja2",
                base_context(
                    request, active="new", error=message,
                    form={"target": target, "mode": mode},
                    modules_help=[
                        {"label": m.label, "tagline": m.tagline, "color": color}
                        for m, color in zip(all_modules(), ("#3987e5", "#1baf7a", "#fab219", "#9085e9"))
                    ],
                ),
                status_code=400,
            )
        if error:
            return form_error(error)

        try:
            rate = max(0.0, float(rate_limit))
        except ValueError:
            rate = 2.0

        # Nunca más rápido que el mínimo del modo pasivo (§1.2), aunque se envíe otro valor.
        rate = min(max(MIN_RATE_LIMIT, rate), 60.0)
        user = current_user(request)
        job = ScanJob(
            id=secrets.token_urlsafe(16), target=target.strip(), mode=mode,
            modules=modules[:200], rate_limit=rate, owner_id=user.id,
        )
        try:
            meter(job, user.id, kind="rescan" if store_for(user).has_scans(job.target) else "scan")
        except CreditError as exc:  # sin saldo o límite del nivel: el análisis no se inicia
            return form_error(str(exc))
        try:
            app.state.jobs[job.id] = job
            app.state.accounts.record_attempt("scan", str(user.id))
            audit("analisis_iniciado", user_id=user.id, ip=client_ip(request), detail=f"modo {mode}")

            authorization = None
            if mode == "audit":
                domains = tuple(
                    d.strip() for d in allowed_domains.replace("\n", ",").split(",") if d.strip()
                )
                authorization = AuthorizationRequest(
                    target=job.target,
                    allowed_domains=domains or (job.target,),
                    authorized_by=authorized_by,
                    contract_reference=contract,
                    confirmed=bool(i_have_authorization),
                )

            _spawn(_run_job(store_for(user), job, authorization=authorization, record=bool(record)))
        except Exception:
            # Si algo falla antes de lanzar el análisis, no queda un trabajo «en curso»
            # para siempre (bloquearía el límite de simultáneos) ni créditos reservados.
            _abandon_job(app, job)
            raise
        return RedirectResponse(f"/escaneo/{job.id}", status_code=303)

    @app.get("/escaneo/{job_id}", response_class=HTMLResponse)
    async def scan_view(request: Request, job_id: str, _: None = Depends(require_auth)):
        job = owned_job(request, job_id)

        if job.status != "done":
            return templates.TemplateResponse(
                request, "scan_status.html.jinja2", base_context(request, active="new", job=job)
            )
        return templates.TemplateResponse(
            request, "scan_result.html.jinja2",
            base_context(request, active="new", json_url=f"/api/escaneo/{job.id}?descargar=1",
                         scan_ref=job.id, pdf_available=pdf_available(), **_result_context(
                app.state.store, job.target, job.result, job.risk, job.created_at,
                current=_current_priorities(app.state.store),
            )),
        )

    def _record_for(target: str, version: int | None) -> ScanRecord:
        """Versión pedida (debe pertenecer al objetivo) o la más reciente."""
        store_ = app.state.store
        record = store_.get_scan(version) if version is not None else store_.latest_scan(target)
        if record is None or record.target != target:
            raise HTTPException(status_code=404, detail="Objetivo sin escaneos registrados")
        return record

    def _record_context(target: str, record: ScanRecord) -> dict:
        store_ = app.state.store
        scan_result = insights.scan_payload(record)
        risk = calculate(modules_for_domain(scan_result, SECURITY)).to_dict()
        versions = store_.versions(target)
        number = next((v["number"] for v in versions if v["id"] == record.id), None)
        snapshot = store_.scan_priorities(record.id)
        return {
            "record": record, "versions": versions, "version_number": number,
            "is_latest": bool(versions) and versions[-1]["id"] == record.id,
            "previous_version": next((v for v in reversed(versions) if v["id"] < record.id), None),
            **_result_context(store_, target, scan_result, risk, record.scanned_at,
                              snapshot=snapshot, current=_current_priorities(store_)),
        }

    @app.get("/objetivo", response_class=HTMLResponse)
    async def target_view(request: Request, target: str, version: int | None = Query(None, ge=1),
                          _: None = Depends(require_auth)):
        record = _record_for(target, version)
        ctx = _record_context(target, record)
        json_url = f"/api/objetivo?target={quote(target, safe='')}&descargar=1"
        # Historial resumido de esta ficha: cambios respecto a la inspección anterior,
        # evolución hasta esta versión y las últimas inspecciones (datos registrados).
        store_ = app.state.store
        upto = [v for v in ctx["versions"] if v["id"] <= record.id]
        recent_changes = None
        if ctx["previous_version"]:
            c = insights.compare_versions(store_.get_scan(ctx["previous_version"]["id"]), record)
            recent_changes = {
                "from": ctx["previous_version"]["number"], "from_id": ctx["previous_version"]["id"],
                "delta": c["score_delta"], "same_scope": c["same_scope"],
                "new": [insights.plain_for_title(f) for f in c["new"]],
                "resolved": [insights.plain_for_title(f) for f in c["resolved"]],
                "not_observed": len(c["not_observed"]), "persisting": len(c["persisting"]),
                "worsened": len(c["worsened"]), "improved": len(c["improved"]),
            }
        history_chart = insights.evolution_chart(
            [{"score": v["score"], "label": f"v{v['number']}", "date": v["scanned_at"][:10]} for v in upto[-12:]],
            width=640, height=200,
        ) if len(upto) > 1 else None
        history_rows = [{**v, "scanned_human": _human_date(v["scanned_at"])} for v in reversed(upto[-5:])]
        return templates.TemplateResponse(
            request, "scan_result.html.jinja2",
            base_context(request, active_target=target, scan_ref=f"n.º {record.id}",
                         archived=store_.is_archived(target), can_archive=True,
                         json_url=json_url, pdf_available=pdf_available(),
                         recent_changes=recent_changes, history_chart=history_chart,
                         history_rows=history_rows, stored_score=(record.score, record.grade), **ctx),
        )

    # -- informe imprimible / PDF -------------------------------------------

    def _report_context(request: Request, target: str, version: int | None, tipo: str, historial: bool) -> dict:
        record = _record_for(target, version)
        ctx = _record_context(target, record)
        comparison = None
        if historial and ctx["previous_version"]:
            older = app.state.store.get_scan(ctx["previous_version"]["id"])
            comparison = insights.compare_versions(older, record)
        chart = insights.evolution_chart(
            [{"score": v["score"], "label": f"v{v['number']}", "date": v["scanned_at"][:10]}
             for v in ctx["versions"] if v["id"] <= record.id][-12:]
        ) if historial else None
        return base_context(
            request, report_kind=tipo, include_history=historial, comparison=comparison,
            evolution=chart, generated_human=_human_date(datetime.now(timezone.utc).isoformat()),
            pdf_available=pdf_available(), **ctx,
        )

    @app.get("/objetivo/informe", response_class=HTMLResponse)
    async def report_view(request: Request, target: str, version: int | None = Query(None, ge=1),
                          tipo: str = Query("ejecutivo", pattern="^(ejecutivo|detallado)$"),
                          historial: bool = False, _: None = Depends(require_auth)):
        return templates.TemplateResponse(
            request, "report_print.html.jinja2", _report_context(request, target, version, tipo, historial)
        )

    @app.get("/objetivo/informe.pdf")
    async def report_pdf(request: Request, target: str, version: int | None = Query(None, ge=1),
                         tipo: str = Query("ejecutivo", pattern="^(ejecutivo|detallado)$"),
                         historial: bool = False, _: None = Depends(require_auth)):
        # Primero la pertenencia (404 si el sitio no es de esta cuenta); después la disponibilidad.
        _record_for(target, version)
        if not pdf_available():
            return HTMLResponse(
                "<!DOCTYPE html><meta charset='utf-8'><title>PDF no disponible</title>"
                "<p>La descarga directa de PDF no está disponible en esta instalación (faltan las "
                "librerías de WeasyPrint). Abre el informe y usa «Imprimir» → «Guardar como PDF».</p>",
                status_code=503,
            )
        ctx = _report_context(request, target, version, tipo, historial)
        html = templates.get_template("report_print.html.jinja2").render(ctx | {"for_pdf": True})
        from weasyprint import HTML  # noqa: PLC0415 — import diferido (librerías del sistema)

        from idata_sentinel.reporting.pdf_export import offline_url_fetcher  # noqa: PLC0415

        pdf = await asyncio.to_thread(lambda: HTML(string=html, url_fetcher=offline_url_fetcher()).write_pdf())
        name = re.sub(r"[^a-z0-9.-]+", "-", _host_of(target).lower()).strip("-") or "sitio"
        return Response(pdf, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="informe-{tipo}-{name}.pdf"',
            "Cache-Control": "no-store",
        })

    # -- historial y versiones --------------------------------------------

    @app.get("/objetivo/historial", response_class=HTMLResponse)
    async def history_view(request: Request, target: str,
                           orden: str = Query("asc", pattern="^(asc|desc)$"),
                           _: None = Depends(require_auth)):
        store_ = app.state.store
        versions = store_.versions(target)
        if not versions:
            raise HTTPException(status_code=404, detail="Objetivo sin escaneos registrados")
        # Todas las inspecciones guardadas: el historial nunca se recorta ni se recalcula.
        records = [store_.get_scan(v["id"]) for v in versions]
        timeline = insights.finding_timeline(records, versions)
        prev = None
        for v, rec in zip(versions, records):
            v["counts"] = insights.severity_counts(rec.findings)
            v["total"] = sum(v["counts"].values())
            v["has_priorities"] = store_.scan_priorities(rec.id) is not None
            v["scanned_human"] = _human_date(v["scanned_at"])
            v["status"] = insights.inspection_status(rec)
            v["delta"] = v["score"] - prev["score"] if prev else None
            if prev:
                c = insights.compare_versions(prev_rec, rec)
                v["changes"] = {
                    "new": [insights.plain_for_title(f) for f in c["new"]],
                    "resolved": [insights.plain_for_title(f) for f in c["resolved"]],
                    "not_observed": len(c["not_observed"]), "worsened": len(c["worsened"]),
                    "improved": len(c["improved"]), "same_scope": c["same_scope"],
                }
            else:
                v["changes"] = None
            prev, prev_rec = v, rec
        latest_cmp = insights.compare_versions(records[-2], records[-1]) if len(records) > 1 else None
        shown = versions[-24:]          # el gráfico muestra hasta 24 puntos para seguir siendo legible
        chart = insights.evolution_chart(
            [{"score": v["score"], "label": f"v{v['number']}", "date": v["scanned_at"][:10], "id": v["id"]}
             for v in shown],
            width=960, height=260,
        )
        return templates.TemplateResponse(
            request, "history.html.jinja2",
            base_context(request, active_target=target, target=target, host=_host_of(target),
                         versions=versions, recent=versions[-12:], timeline=timeline, latest_cmp=latest_cmp,
                         evolution=chart, archived=store_.is_archived(target), orden=orden,
                         chart_hidden=len(versions) - len(shown),
                         older_hidden=max(0, len(versions) - 12)),
        )

    @app.get("/objetivo/versiones", response_class=HTMLResponse)
    async def versions_compare(request: Request, target: str, desde: int | None = Query(None, ge=1),
                               hasta: int | None = Query(None, ge=1),
                               v: list[int] = Query(default_factory=list),
                               _: None = Depends(require_auth)):
        store_ = app.state.store
        versions = store_.versions(target)
        if len(versions) < 2:
            raise HTTPException(status_code=404, detail="Se necesitan al menos dos versiones guardadas")
        ids = [x["id"] for x in versions]
        # Selección múltiple desde el historial (?v=..&v=..): solo versiones de este objetivo.
        selected = sorted({i for i in v if i in ids})
        if v:
            if len(selected) < 2:
                raise HTTPException(status_code=400, detail="Elige al menos dos versiones de este sitio")
            desde, hasta = selected[0], selected[-1]
        else:
            hasta = hasta if hasta in ids else ids[-1]
            desde = desde if desde in ids else next((i for i in reversed(ids) if i < hasta), ids[0])
            if desde == hasta:
                raise HTTPException(status_code=400, detail="Elige dos versiones distintas")
            selected = sorted({desde, hasta})
        records = [store_.get_scan(i) for i in selected]
        older, newer = records[0], records[-1]
        cmp = insights.compare_versions(older, newer)
        number = {x["id"]: x["number"] for x in versions}
        steps = insights.version_steps(records, number) if len(records) > 2 else []
        return templates.TemplateResponse(
            request, "versions_compare.html.jinja2",
            base_context(request, active_target=target, target=target, host=_host_of(target),
                         versions=versions, cmp=cmp, number=number, steps=steps, selected=selected,
                         older_human=_human_date(older.scanned_at), newer_human=_human_date(newer.scanned_at)),
        )

    # -- prioridades personalizadas ---------------------------------------

    def _priorities_page(request: Request, *, preview_target: str = "", notice=None, errors=None,
                         form_values: dict | None = None, status_code: int = 200):
        store_ = app.state.store
        saved = store_.get_priorities()
        current = custom_score.complete(saved["priorities"] if saved else None)
        values = form_values or current
        targets = store_.active_targets()
        preview_target = preview_target if preview_target in targets else (targets[0] if targets else "")
        preview = None
        if preview_target:
            findings = insights.security_findings(store_.latest_scan(preview_target))
            preview = {"target": preview_target, "host": _host_of(preview_target),
                       "result": custom_score.personalized(findings, values),
                       "saved": custom_score.personalized(findings, current)}
        return templates.TemplateResponse(
            request, "priorities.html.jinja2",
            base_context(request, active="priorities", aspects=custom_score.aspects(),
                         levels=custom_score.PRIORITY_LEVELS, values=values, saved=saved,
                         preview=preview, preview_targets=targets, notice=notice, errors=errors or []),
            status_code=status_code,
        )

    @app.get("/prioridades", response_class=HTMLResponse)
    async def priorities_view(request: Request, vista: str = "", aviso: str = "",
                              _: None = Depends(require_auth)):
        notice = {"guardado": ("good", "Prioridades guardadas",
                               "Los próximos análisis registrarán esta configuración. Los anteriores conservan la suya."),
                  "restablecido": ("good", "Prioridades restablecidas", "Todos los aspectos volvieron a «Media»: "
                                   "la puntuación personalizada coincide con la técnica."),
                  "error-seguridad": ("critical", "No se pudo guardar",
                                      "La verificación de seguridad del formulario falló. Recarga la página e inténtalo de nuevo."),
                  }.get(aviso)
        return _priorities_page(request, preview_target=vista, notice=notice)

    @app.post("/prioridades")
    async def priorities_save(request: Request, _: None = Depends(require_auth)):
        form = await request.form()
        if not csrf_ok(request, str(form.get("csrf_token", ""))):
            return RedirectResponse("/prioridades?aviso=error-seguridad", status_code=303)
        if form.get("accion") == "restablecer":
            app.state.store.save_priorities(custom_score.default_priorities())
            return RedirectResponse("/prioridades?aviso=restablecido", status_code=303)
        values, errors = custom_score.validate_priorities(
            {k: str(form.get(f"p_{k}", "")) for k in custom_score.aspect_keys()}
        )
        if errors:
            return _priorities_page(request, errors=errors, form_values=values, status_code=400)
        app.state.store.save_priorities(values)
        vista = str(form.get("vista", ""))
        suffix = f"&vista={quote(vista, safe='')}" if vista else ""
        return RedirectResponse(f"/prioridades?aviso=guardado{suffix}", status_code=303)

    @app.get("/api/prioridades/vista-previa")
    async def priorities_preview(request: Request, target: str, _: None = Depends(require_auth)):
        """Vista previa sin guardar: el cálculo es el mismo del servidor (una sola fórmula)."""
        record = app.state.store.latest_scan(target)
        if record is None:
            raise HTTPException(status_code=404, detail="Objetivo sin escaneos registrados")
        values, errors = custom_score.validate_priorities(
            {k: request.query_params.get(f"p_{k}", "") for k in custom_score.aspect_keys()}
        )
        if errors:
            return JSONResponse({"errors": errors}, status_code=400)
        result = custom_score.personalized(insights.security_findings(record), values)
        return JSONResponse(result.to_dict(), headers={"Cache-Control": "no-store"})

    # -- comparador de sitios ---------------------------------------------

    def _compare_targets(raw: list[str]) -> list[str]:
        seen: list[str] = []
        for t in raw:
            t = (t or "").strip()
            if t and t not in seen:
                seen.append(t)
        return seen

    @app.get("/comparar", response_class=HTMLResponse)
    async def compare_setup(request: Request, objetivo: list[str] = Query(default=[]),
                            _: None = Depends(require_auth)):
        store_ = app.state.store
        rows = []
        for t in store_.active_targets():
            latest = store_.latest_scan(t)
            rows.append({"target": t, "host": _host_of(t), "grade": latest.grade, "score": latest.score,
                         "scanned_human": _human_date(latest.scanned_at)})
        return templates.TemplateResponse(
            request, "compare_setup.html.jinja2",
            base_context(request, active="compare", saved_targets=rows, preselected=set(objetivo),
                         max_sites=insights.MAX_COMPARE, error=tier_problem(current_user(request), "compare"),
                         new_urls=[]),
        )

    @app.post("/comparar")
    async def compare_start(request: Request, _: None = Depends(require_auth)):
        form = await request.form()
        store_ = app.state.store
        if not csrf_ok(request, str(form.get("csrf_token", ""))):
            return RedirectResponse("/comparar?aviso=error-seguridad", status_code=303)
        chosen = _compare_targets([str(v) for v in form.getlist("objetivo")])
        chosen = [t for t in chosen if store_.has_scans(t)]
        new_urls = _compare_targets([str(v) for v in form.getlist("nueva_url")])
        new_urls = [u for u in new_urls if u not in chosen]

        error = tier_problem(current_user(request), "compare")
        for url in ([] if error else new_urls):
            problem = ("La dirección es demasiado larga (máximo 2048 caracteres)." if len(url) > 2048
                       else _validate_scan_form(url, "passive", "", "", ""))
            if problem:
                error = f"{url[:80]}{'…' if len(url) > 80 else ''}: {problem}"
                break
        total = len(chosen) + len(new_urls)
        if not error and total < 2:
            error = "Selecciona o agrega al menos dos sitios para compararlos."
        if not error and total > insights.MAX_COMPARE:
            error = f"Puedes comparar hasta {insights.MAX_COMPARE} sitios a la vez."
        if not error and new_urls and not form.get("autorizacion"):
            error = "Confirma que los sitios nuevos son propios o que cuentas con autorización para analizarlos."
        if not error and new_urls:
            error = scan_quota_problem(current_user(request), len(new_urls))
        # Créditos: se reservan TODOS los análisis nuevos antes de iniciar ninguno; si
        # alguno no alcanza, se devuelven los ya reservados y no se inicia nada.
        metered: list[ScanJob] = []
        if not error and new_urls:
            user = current_user(request)
            try:
                for url in new_urls:
                    job = ScanJob(id=secrets.token_urlsafe(16), target=url.strip(), mode="passive",
                                  modules="all", rate_limit=MIN_RATE_LIMIT, owner_id=user.id)
                    metered.append(meter(job, user.id, kind="compare"))
            except CreditError as exc:
                for job in metered:
                    if job.settle is not None:
                        job.settle("cancelled")
                metered, error = [], str(exc)
        if error:
            rows = [{"target": t, "host": _host_of(t), "grade": store_.latest_scan(t).grade,
                     "score": store_.latest_scan(t).score,
                     "scanned_human": _human_date(store_.latest_scan(t).scanned_at)}
                    for t in store_.active_targets()]
            return templates.TemplateResponse(
                request, "compare_setup.html.jinja2",
                base_context(request, active="compare", saved_targets=rows, preselected=set(chosen),
                             max_sites=insights.MAX_COMPARE, error=error, new_urls=new_urls),
                status_code=400,
            )

        if not new_urls:
            query = "&".join(f"objetivo={quote(t, safe='')}" for t in chosen)
            return RedirectResponse(f"/comparar/resultado?{query}", status_code=303)

        # Sitios nuevos: análisis pasivo, guardado, con la misma cola que un análisis manual.
        job_ids = []
        user = current_user(request)
        for index, job in enumerate(metered):
            try:
                app.state.jobs[job.id] = job
                app.state.accounts.record_attempt("scan", str(user.id))
                _spawn(_run_job(store_for(user), job, authorization=None, record=True))
            except Exception:
                for pending in metered[index:]:   # los ya lanzados siguen su curso normal
                    _abandon_job(app, pending)
                raise
            job_ids.append(job.id)
        audit("analisis_iniciado", user_id=user.id, ip=client_ip(request), detail=f"comparación ({len(job_ids)})")
        cid = secrets.token_urlsafe(16)
        app.state.comparisons[cid] = {"targets": chosen + [u.strip() for u in new_urls], "jobs": job_ids,
                                      "owner_id": user.id, "started_ts": time.time()}
        for old_cid, old in list(app.state.comparisons.items()):
            if time.time() - old.get("started_ts", 0) > JOB_RETENTION_SECONDS:
                app.state.comparisons.pop(old_cid, None)
        return RedirectResponse(f"/comparar/progreso/{cid}", status_code=303)

    @app.get("/comparar/progreso/{cid}", response_class=HTMLResponse)
    async def compare_progress(request: Request, cid: str, _: None = Depends(require_auth)):
        entry = app.state.comparisons.get(cid)
        if entry is None or entry.get("owner_id") != current_user(request).id:
            raise HTTPException(status_code=404, detail="Comparación no encontrada")
        jobs = [app.state.jobs[j] for j in entry["jobs"]
                if j in app.state.jobs and app.state.jobs[j].owner_id == current_user(request).id]
        pending = [j for j in jobs if j.status == "running"]
        ready = [t for t in entry["targets"] if app.state.store.has_scans(t)]
        query = "&".join(f"objetivo={quote(t, safe='')}" for t in ready)
        return templates.TemplateResponse(
            request, "compare_progress.html.jinja2",
            base_context(request, active="compare", jobs=jobs, pending=pending, ready=ready,
                         result_url=f"/comparar/resultado?{query}" if len(ready) >= 2 else None,
                         failed=[j for j in jobs if j.status == "error"]),
        )

    @app.get("/comparar/resultado", response_class=HTMLResponse)
    async def compare_result(request: Request, objetivo: list[str] = Query(default=[]),
                             _: None = Depends(require_auth)):
        store_ = app.state.store
        if tier_problem(current_user(request), "compare"):
            return RedirectResponse("/comparar", status_code=303)
        targets = _compare_targets(objetivo)[: insights.MAX_COMPARE]
        records = [r for r in (store_.latest_scan(t) for t in targets) if r is not None]
        missing = [t for t in targets if not store_.has_scans(t)]
        if len(records) < 2:
            raise HTTPException(status_code=404, detail="Se necesitan al menos dos sitios con análisis guardados")
        priorities = _current_priorities(store_)
        cmp = insights.build_comparison(records, priorities, _finding_groups)
        for s in cmp["sites"]:
            s["host"] = _host_of(s["target"])
            s["scanned_human"] = _human_date(s["scanned_at"])
        return templates.TemplateResponse(
            request, "compare_result.html.jinja2",
            base_context(request, active="compare", cmp=cmp, missing=missing,
                         priorities_default=all(v == custom_score.DEFAULT_LEVEL for v in priorities.values())),
        )

    # -- gestión de objetivos: archivar (eliminar de la interfaz) y restaurar ----
    #
    # No se borra ninguna fila de `scans`: el objetivo solo se marca como
    # archivado. Ver `archived_targets` en storage/db.py.

    @app.get("/objetivo/eliminar", response_class=HTMLResponse)
    async def target_delete_confirm(request: Request, target: str, _: None = Depends(require_auth)):
        """Confirmación sin JavaScript (con JavaScript se usa el modal)."""
        store_ = app.state.store
        if not store_.has_scans(target):
            raise HTTPException(status_code=404, detail="Objetivo sin escaneos registrados")
        return templates.TemplateResponse(
            request, "target_delete.html.jinja2",
            base_context(request, active_target=target, target=target, host=_host_of(target),
                         monitor=store_.get_monitor(target), already=store_.is_archived(target)),
        )

    @app.post("/objetivo/eliminar")
    async def target_archive(request: Request, _: None = Depends(require_auth),
                             target: str = Form(...), csrf_token: str = Form("")):
        store_ = app.state.store
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/?aviso=error-seguridad", status_code=303)
        if not store_.has_scans(target):
            return RedirectResponse("/?aviso=no-encontrado", status_code=303)
        monitor = store_.get_monitor(target)
        if monitor and monitor.active:
            # Un monitor activo seguiría analizando el objetivo oculto: se pide quitarlo antes.
            return RedirectResponse(f"/?aviso=monitor-activo&objetivo={quote(target, safe='')}", status_code=303)
        store_.archive_target(target)
        return RedirectResponse(f"/?aviso=eliminado&objetivo={quote(target, safe='')}", status_code=303)

    @app.post("/objetivo/restaurar")
    async def target_restore(request: Request, _: None = Depends(require_auth),
                             target: str = Form(...), csrf_token: str = Form("")):
        store_ = app.state.store
        if not csrf_ok(request, csrf_token):
            return RedirectResponse("/?aviso=error-seguridad", status_code=303)
        if not store_.restore_target(target):
            return RedirectResponse("/?aviso=no-encontrado", status_code=303)
        return RedirectResponse(f"/?aviso=restaurado&objetivo={quote(target, safe='')}", status_code=303)

    @app.get("/ayuda", response_class=HTMLResponse)
    async def help_view(request: Request, _: None = Depends(require_auth)):
        return templates.TemplateResponse(
            request, "help.html.jinja2",
            base_context(request, active="help", modules=all_modules(), center=learning_center(),
                         aspects=custom_score.aspects(), levels=custom_score.PRIORITY_LEVELS),
        )

    # -- API JSON (contrato estable, §9.3) ---------------------------------

    @app.get("/api/escaneo/{job_id}")
    async def api_job(request: Request, job_id: str, descargar: bool = False, _: None = Depends(require_auth)):
        job = owned_job(request, job_id)
        return JSONResponse({
            "id": job.id, "target": job.target, "mode": job.mode, "status": job.status,
            "stage": job.stage, "error": job.error, "risk": job.risk, "result": job.result,
        }, headers=_download_headers(job.target) if descargar else None)

    @app.get("/api/objetivo")
    async def api_target(target: str, descargar: bool = False, _: None = Depends(require_auth)):
        record = app.state.store.latest_scan(target)
        if record is None:
            raise HTTPException(status_code=404, detail="Objetivo sin escaneos registrados")
        modules = _group_by_module(record.findings)
        return JSONResponse({
            "target": record.target, "mode": record.mode, "scanned_at": record.scanned_at,
            "risk": calculate(modules).to_dict(), "modules": modules,
            "artifacts": record.artifacts,
        }, headers=_download_headers(record.target) if descargar else None)

    def _download_headers(target: str) -> dict:
        """`?descargar=1` (botón «Datos (JSON)»): se guarda como archivo. Sin el parámetro,
        la respuesta es la de siempre para quien consume la API."""
        name = re.sub(r"[^a-z0-9.-]+", "-", _host_of(target).lower()).strip("-") or "sitio"
        return {"Content-Disposition": f'attachment; filename="datos-{name}.json"'}

    @app.get("/api/modulos")
    async def api_modules(_: None = Depends(require_auth)):
        return JSONResponse([m.to_dict() for m in all_modules()])

    @app.get("/api/salud")
    async def api_health():
        # Sin autenticación (la usa el healthcheck del contenedor): no expone configuración.
        return JSONResponse({"status": "ok"})

    # -- errores y cabeceras de seguridad ------------------------------------

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Solo los nombres de los campos: no se devuelve lo que envió el cliente.
        fields = sorted({str(e.get("loc", ["", ""])[-1]) for e in exc.errors()})[:10]
        if _wants_html(request):
            return _error_page(422, "Datos incompletos o no válidos",
                               "Faltan datos o alguno no tiene el formato esperado. Vuelve atrás y revisa el formulario.")
        return JSONResponse({"detail": "Datos inválidos en la petición.", "campos": fields}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        """Errores HTTP (404, 400…). La API (/api/*) y quien pide JSON reciben el JSON
        de siempre; el navegador, una página legible. Las redirecciones (p. ej. a
        /ingresar) se respetan tal cual."""
        headers = getattr(exc, "headers", None) or {}
        if 300 <= exc.status_code < 400 or exc.status_code in (204, 304):
            return Response(status_code=exc.status_code, headers=headers)
        if not _wants_html(request):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=headers)
        title = _ERROR_TITLES.get(exc.status_code, "No se pudo completar")
        detail = exc.detail if isinstance(exc.detail, str) else title
        if detail in ("Not Found", "Method Not Allowed"):   # textos genéricos de Starlette, en inglés
            detail = _ERROR_HINTS.get(exc.status_code, title)
        return _error_page(exc.status_code, title, detail, headers=headers)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        # El detalle va solo al registro del servidor; la respuesta no revela rutas,
        # consultas SQL, versiones ni configuración.
        ref = secrets.token_hex(4)
        logger.error("error no controlado ref=%s en %s %s", ref, request.method, request.url.path, exc_info=exc)
        return _error_page(500, "Ocurrió un error inesperado",
                           f"Si se repite, informa la referencia {ref}.")

    app.add_middleware(_SecurityHeadersMiddleware, https=lambda: bool(app.state.https))
    app.add_middleware(_BodyLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    return app


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_EMPTY = ScanRecord(
    id=0, target="", mode="passive", scanned_at="", score=0, grade="",
    findings=[], artifacts={}, is_baseline=False,
)


def _validate_scan_form(
    target: str, mode: str, confirmed: str, authorized_by: str, contract: str
) -> str | None:
    if not target.strip().startswith(("http://", "https://")):
        return "La URL debe incluir el esquema, por ejemplo https://ejemplo.cl"
    problem = _target_problem(target)
    if problem:
        return problem
    if mode not in ("passive", "audit"):
        return "Modo inválido."
    if mode == "audit":
        if not confirmed:
            return "El modo auditoría exige declarar que cuentas con autorización escrita."
        if not authorized_by.strip() or not contract.strip():
            return "Indica quién autoriza y el número de contrato u orden de compra."
    return None


def _group_by_module(findings: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for finding in findings:
        grouped.setdefault(finding.get("module", "desconocido"), []).append(finding)
    return grouped


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        if f.get("status") in ("fail", "warning"):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _build_overview(store: ScanStore) -> tuple[list[dict], dict]:
    overview: list[dict] = []
    total_severe = total_assets = total_reachable = total_scans = 0
    scores: list[int] = []
    severity_totals = {key: 0 for key in SEVERITY_ORDER}

    for target in store.active_targets():
        history = store.history(target)
        latest = history[-1]
        counts = _severity_counts(latest.findings)
        surface = latest.surface_map() or {}
        totals = surface.get("totals", {})

        overview.append({
            "target": target,
            "host": _host_of(target),
            "score": latest.score,
            "grade": latest.grade,
            "grade_color": grade_color(latest.grade),
            "spark": sparkline([r.score for r in history], width=120, height=32),
            "segments": severity_segments(counts),
            "scanned_at": latest.scanned_at[:16].replace("T", " "),
            "scanned_human": _human_date(latest.scanned_at),
            "counts": counts,
        })
        scores.append(latest.score)
        total_scans += len(history)
        total_severe += counts.get("critical", 0) + counts.get("high", 0)
        total_assets += totals.get("discovered", 0)
        total_reachable += totals.get("reachable", 0)
        for key in SEVERITY_ORDER:
            severity_totals[key] += counts.get(key, 0)

    avg = round(sum(scores) / len(scores)) if scores else 0
    kpis = {
        "targets": len(overview), "scans": total_scans, "avg_score": avg,
        "avg_color": grade_color(_grade_of(avg)), "avg_grade": _grade_of(avg), "severe": total_severe,
        "assets": total_assets, "reachable": total_reachable,
        "severity_totals": severity_totals,
        "targets_with_severe": sum(1 for r in overview if r["counts"]["critical"] or r["counts"]["high"]),
    }
    return overview, kpis


def _notice(store: ScanStore, code: str, target: str) -> dict | None:
    """Aviso tras archivar/restaurar. Solo nombra un objetivo si su estado en la base
    confirma el mensaje: un enlace manipulado no puede mostrar textos arbitrarios."""
    if code == "eliminado" and target and store.is_archived(target):
        return {"tone": "good", "title": "Objetivo eliminado del panel",
                "text": "Sus análisis, hallazgos y evidencias se conservan. Puedes restaurarlo cuando lo necesites.",
                "target": target, "host": _host_of(target), "restore": True}
    if code == "restaurado" and target and store.has_scans(target) and not store.is_archived(target):
        return {"tone": "good", "title": "Objetivo restaurado",
                "text": "Vuelve a aparecer en el panel con todo su historial.",
                "target": target, "host": _host_of(target), "restore": False}
    if code == "monitor-activo" and target and (m := store.get_monitor(target)) and m.active:
        return {"tone": "warn", "title": "No se eliminó el objetivo",
                "text": "Tiene un monitoreo programado activo que lo seguiría analizando. Quítalo primero con "
                        "«idata-sentinel monitor remove» y vuelve a intentarlo.",
                "target": target, "host": _host_of(target), "restore": False}
    if code == "no-encontrado":
        return {"tone": "warn", "title": "No se encontró el objetivo",
                "text": "Es posible que ya se haya eliminado o restaurado. La lista está actualizada.",
                "target": "", "host": "", "restore": False}
    if code == "error-seguridad":
        return {"tone": "critical", "title": "No se pudo completar la acción",
                "text": "La verificación de seguridad del formulario falló (por ejemplo, porque el servidor se "
                        "reinició). Recarga la página e inténtalo de nuevo.",
                "target": "", "host": "", "restore": False}
    return None


def _grade_of(score: int) -> str:
    for threshold, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return grade
    return "F"


def _result_context(
    store: ScanStore, target: str, scan_result: dict, risk: dict, scanned_at: str,
    *, snapshot: dict | None = None, current: dict | None = None,
) -> dict:
    ctx = _base_result_context(store, target, scan_result, risk, scanned_at)
    # Puntuación personalizada: con las prioridades registradas por este análisis
    # si existen; si no (análisis anterior a la función), con las vigentes.
    current = current or custom_score.default_priorities()
    used = custom_score.complete(snapshot["priorities"]) if snapshot else current
    security = [f for group in modules_for_domain(scan_result, SECURITY).values() for f in group]
    security_ids = {f["id"] for f in security}
    score_groups = [g for g in ctx["finding_groups"] if any(f["id"] in security_ids for f in g["items"])]
    _decorate_groups(ctx["finding_groups"], used)
    explained = insights.score_insights(security, score_groups, used)
    with_current = custom_score.personalized(security, current) if snapshot and used != current else None
    ctx.update({
        "explained": explained,
        "personal": explained["personal"],
        "personal_current": with_current,
        "priorities_used": used,
        "priorities_snapshot": snapshot,
        "aspect_options": sorted({(g["aspect_key"], g["aspect_label"]) for g in ctx["finding_groups"]},
                                 key=lambda x: x[1]),
        "donut": _donut(ctx["severity_counts"]),
    })
    return ctx


def _donut(counts: dict[str, int]) -> list[dict]:
    """Segmentos del anillo de distribución por severidad (circunferencia r=40: 251.33)."""
    total = sum(counts.get(k, 0) for k in SEVERITY_ORDER)
    if not total:
        return []
    circumference, offset, out = 251.33, 0.0, []
    for key in SEVERITY_ORDER:
        n = counts.get(key, 0)
        if not n:
            continue
        length = circumference * n / total
        out.append({"key": key, "label": SEVERITY_LABELS[key], "count": n,
                    "percent": round(n * 100 / total), "dash": f"{length:.2f} {circumference - length:.2f}",
                    "offset": f"{-offset:.2f}"})
        offset += length
    return out


def _base_result_context(
    store: ScanStore, target: str, scan_result: dict, risk: dict, scanned_at: str
) -> dict:
    report = build_report_context(scan_result, risk)
    history = store.history(target)
    trend = None
    spark = sparkline([])
    if len(history) > 1:
        from idata_sentinel.modules.monitoring.diff import build_trend

        trend = build_trend(history)
        spark = sparkline([p["score"] for p in trend["points"]], width=280, height=64)

    findings = report["all_findings"]
    groups = _finding_groups(findings)
    severe_groups = [g for g in groups if g["severity"] in _SEVERE]
    technical = report["technical_findings"]
    return {
        "target": target,
        "host": _host_of(target),
        "show_full_url": _has_extra_url_parts(target),
        "mode": scan_result["mode"],
        "mode_label": report["mode_label"],
        "scanned_at": scanned_at[:16].replace("T", " "),
        "scanned_human": _human_date(scanned_at),
        "severity_counts": report["severity_counts"],
        "finding_groups": groups,
        "attention": (severe_groups or groups)[:5],
        "worst_severity": groups[0]["severity"] if groups else None,
        "categories": sorted({g["category"] for g in groups}),
        "anchor_by_id": {f["id"]: g["anchor"] for g in groups for f in g["items"]},
        "informational": [f for f in technical if f["status"] == "info"],
        # Resumen legible de la evidencia; el texto original se conserva en "raw".
        "evidence_overview": insights.evidence_overview(technical, plain_language_for),
        "passed_count": sum(1 for f in technical if f["status"] == "pass"),
        "coverage_notice": report["coverage_notice"],
        "score": risk["score"],
        "grade": risk["grade"],
        "grade_color": grade_color(risk["grade"]),
        "segments": severity_segments(_severity_counts(findings)),
        "total_findings": len(findings),
        "findings": findings,
        "module_summaries": report["module_summaries"],
        "surface_map": report["surface_map"],
        "compliance": report["compliance"],
        "monitoring": scan_result.get("artifacts", {}).get("monitoring", {}).get("monitoring"),
        "trend": trend,
        "spark": spark,
    }


#: Referencias a las tareas en segundo plano: asyncio solo guarda referencias
#: débiles, y una tarea sin referencia puede desaparecer a mitad del análisis.
_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _spawn(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    return task


async def _run_job(
    store: ScanStore, job: ScanJob, *, authorization: AuthorizationRequest | None, record: bool
) -> None:
    """Ejecuta un análisis y lo guarda en el almacén de **la cuenta dueña**
    (recibido explícitamente: no depende de la petición que lo inició)."""
    started, engine = time.monotonic(), None
    try:
        job.stage = "Ejecutando los módulos de diagnóstico…"
        engine = Engine(rate_limit_seconds=job.rate_limit)
        engine.register_module(VulnIdentificationModule())
        engine.register_module(AssetInventoryModule())
        engine.register_module(DataPrivacyModule())
        if record:
            engine.register_module(MonitoringModule(store))

        result = await engine.scan(ScanRequest(
            target=job.target, mode=job.mode,
            modules=_resolve_modules(job.modules), authorization=authorization,
        ))
        risk = calculate(modules_for_domain(result, SECURITY))

        if record:
            job.stage = "Guardando el resultado…"
            saved = store.record_scan(
                target=job.target, mode=result["mode"], score=risk.score, grade=risk.grade,
                findings=[f for group in result["modules"].values() for f in group],
                artifacts=result.get("artifacts", {}),
            )
            # Foto de las prioridades vigentes: la versión conserva con qué
            # configuración se evaluó aunque el perfil cambie después.
            store.record_scan_priorities(saved.id, _current_priorities(store))
            # Un análisis nuevo y guardado de un objetivo archivado lo vuelve a mostrar.
            store.restore_target(job.target)

        job.result = result
        job.risk = risk.to_dict()
        job.status = "done"
        job.stage = "Completado"
    except Exception as e:
        # El detalle técnico (tipo de error, rutas, consultas) queda solo en el
        # registro del servidor; en pantalla se muestra un mensaje general.
        logger.exception("el escaneo %s falló", job.id)
        job.status = "error"
        job.error = _public_job_error(e)
    finally:
        _record_job_metrics(job, engine, time.monotonic() - started)


def _record_job_metrics(job: ScanJob, engine: Engine | None, seconds: float) -> None:
    """Cobra o devuelve la reserva y anota el consumo real. Nunca hace fallar el análisis."""
    # Si sigue "running" aquí, el análisis se interrumpió (cancelado o servidor detenido).
    outcome = {"done": "done", "error": "error"}.get(job.status, "cancelled")
    if job.settle is not None:
        try:
            job.settle(outcome)
        except Exception:  # noqa: BLE001 — una reserva abierta se devuelve al reiniciar
            logger.exception("no se pudo cerrar la reserva de créditos del análisis %s", job.id)
    if job.metrics_sink is None:
        return
    metrics = engine.last_metrics if engine is not None else {"modules": {}, "requests": 0}
    try:
        job.metrics_sink(outcome=outcome, seconds=seconds, requests=metrics.get("requests", 0),
                         module_stats=metrics.get("modules", {}))
    except Exception:  # noqa: BLE001 — medir nunca debe romper un análisis
        logger.exception("no se pudo registrar el consumo del análisis %s", job.id)


_ERROR_TITLES = {400: "Solicitud no válida", 401: "Inicia sesión", 403: "Acceso no permitido",
                 404: "Página no encontrada", 405: "Acción no permitida", 413: "Petición demasiado grande",
                 422: "Datos incompletos o no válidos", 429: "Demasiadas solicitudes"}
_ERROR_HINTS = {404: "La dirección no existe o ya no está disponible para tu cuenta.",
                405: "Esta dirección no admite esa acción. Usa los botones de la plataforma."}


def _wants_html(request: Request) -> bool:
    """Página de error en HTML salvo en la API (/api/*) o si el cliente pide solo JSON."""
    if request.url.path.startswith("/api/"):
        return False
    accept = request.headers.get("accept", "")
    return "text/html" in accept or "application/json" not in accept


def _error_page(status: int, title: str, detail: str, *, headers: dict | None = None) -> HTMLResponse:
    """Página de error mínima y autónoma (sin plantillas: también sirve si fallan ellas)."""
    from markupsafe import escape  # noqa: PLC0415

    return HTMLResponse(
        "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{escape(title)} · IDATA Sentinel</title>"
        "<style>body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;max-width:40rem;margin:3rem auto;"
        "padding:0 16px;line-height:1.55;color:#1b2a4a;background:#fff;overflow-wrap:anywhere}"
        "a{color:#1d5fbf}code{font-size:.95em}"
        "@media (prefers-color-scheme:dark){body{color:#e6e9ef;background:#141821}a{color:#8db8ff}}</style>"
        f"</head><body><main><p>Error {int(status)}</p><h1>{escape(title)}</h1><p>{escape(detail)}</p>"
        "<p><a href='/'>Volver al inicio</a></p></main></body></html>",
        status_code=status, headers=headers,
    )


def _abandon_job(app: FastAPI, job: ScanJob) -> None:
    """Un análisis que no llegó a lanzarse: se quita de la cola y se devuelve su reserva."""
    app.state.jobs.pop(job.id, None)
    job.status = "error"
    if job.settle is not None:
        try:
            job.settle("cancelled")
        except Exception:  # noqa: BLE001 — una reserva abierta se devuelve al reiniciar
            logger.exception("no se pudo devolver la reserva del análisis %s", job.id)
        job.settle = None


def _public_job_error(exc: Exception) -> str:
    del exc  # el detalle queda en el registro del servidor (logger.exception)
    return "El análisis no pudo completarse por un error interno. Revisa la dirección e inténtalo de nuevo."


class _SecurityHeadersMiddleware:
    """Cabeceras de seguridad en todas las respuestas (middleware ASGI puro).

    * CSP con *nonce* por respuesta: solo se ejecutan los scripts propios
      (/static/app.js y el script de tema marcado con el nonce). Un HTML inyectado
      no puede ejecutar JavaScript aunque escapara del autoescape.
    * Las páginas con datos no se guardan en caché (`no-store`): al cerrar sesión,
      el botón «Atrás» no muestra información de la cuenta.
    """

    def __init__(self, app, *, https) -> None:
        self.app = app
        self.https = https

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        nonce = secrets.token_urlsafe(16)
        scope.setdefault("state", {})["csp_nonce"] = nonce
        is_static = scope.get("path", "").startswith("/static/")
        secure = self.https() or scope.get("scheme") == "https"

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in (b"server", b"x-powered-by")]
                present = {k.lower() for k, _ in headers}

                def add(name: str, value: str) -> None:
                    if name.encode() not in present:
                        headers.append((name.encode(), value.encode()))

                add("content-security-policy",
                    f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; "
                    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
                add("x-content-type-options", "nosniff")
                add("x-frame-options", "DENY")
                add("referrer-policy", "same-origin")
                add("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
                add("cross-origin-opener-policy", "same-origin")
                add("cross-origin-resource-policy", "same-origin")
                if secure:
                    add("strict-transport-security", "max-age=31536000; includeSubDomains")
                if not is_static:
                    add("cache-control", "no-store")
                    add("pragma", "no-cache")
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class _BodyLimitMiddleware:
    """Rechaza cuerpos de petición mayores que `max_bytes` (413) antes de que
    la aplicación los acumule en memoria."""

    def __init__(self, app, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    too_big = int(value) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    await _plain_response(send, 413, "La petición es demasiado grande.")
                    return
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLarge:
            await _plain_response(send, 413, "La petición es demasiado grande.")


class _BodyTooLarge(Exception):
    pass


async def _plain_response(send, status: int, text: str) -> None:
    body = text.encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


EMAIL_FIELD_MAX = 254

#: Nombres que siempre apuntan al propio servidor o a su red local.
_LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")


def _target_problem(target: str) -> str | None:
    """Validación de la URL a analizar (primera barrera; la definitiva es la
    validación de IP al conectar, en core/net_guard.py)."""
    target = (target or "").strip()
    if len(target) > 2048:
        return "La dirección es demasiado larga (máximo 2048 caracteres)."
    if any(ord(c) < 33 for c in target):
        return "La dirección no puede contener espacios ni caracteres de control."
    try:
        parsed = urlparse(target)
        port = parsed.port
    except ValueError:
        return "La dirección no es una URL válida."
    if parsed.scheme not in ("http", "https"):
        return "La URL debe incluir el esquema, por ejemplo https://ejemplo.cl"
    if parsed.username is not None or parsed.password is not None:
        return "La dirección no puede incluir usuario ni contraseña."
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return "La dirección no indica un sitio. Ejemplo: https://ejemplo.cl"
    if port is not None and not 1 <= port <= 65535:
        return "El puerto de la dirección no es válido."
    if private_targets_allowed():
        return None
    ip = literal_ip(host)
    if ip is not None:
        if not is_public_ip(ip):
            return "No se pueden analizar direcciones privadas, locales o internas: solo sitios públicos."
        return None
    if host in _LOCAL_NAMES or host.endswith(_LOCAL_SUFFIXES) or "." not in host:
        return "No se pueden analizar direcciones privadas, locales o internas: solo sitios públicos."
    # Formas numéricas que el sistema interpreta como IP (127.1, 0177.0.0.1, 0x7f.0.0.1…).
    numeric = _inet_aton_like(host)
    if numeric is not None:
        if not is_public_ip(numeric):
            return "No se pueden analizar direcciones privadas, locales o internas: solo sitios públicos."
        return "Escribe la dirección IP en su forma habitual, por ejemplo https://203.0.113.10"
    return None


def _inet_aton_like(host: str) -> ipaddress.IPv4Address | None:
    """IPv4 según las reglas de inet_aton (1 a 4 partes; decimal, octal con 0 inicial
    o hexadecimal con 0x). None si `host` no es una de esas formas numéricas."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        low = p.lower()
        if low.startswith("0x"):
            digits = low[2:]
            if digits and not all(c in "0123456789abcdef" for c in digits):
                return None
            nums.append(int(digits or "0", 16))
        elif len(p) > 1 and p.startswith("0"):
            if not all(c in "01234567" for c in p):
                return None
            nums.append(int(p, 8))
        elif p.isascii() and p.isdigit():
            nums.append(int(p))
        else:
            return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = (value << 8) | n
    return ipaddress.IPv4Address((value << (8 * (4 - len(head)))) | last)


def _asset_version() -> str:
    """Huella corta de los archivos estáticos (fecha de modificación), para el ?v= de los enlaces."""
    try:
        stamps = [int((_BASE_DIR / "static" / name).stat().st_mtime) for name in ("app.css", "app.js", "landing.css", "landing.js")]
    except OSError:
        return "0"
    return format(max(stamps), "x")


app = None  # se construye en tiempo de arranque (uvicorn factory)


def get_app() -> FastAPI:
    """Punto de entrada para uvicorn: `uvicorn idata_sentinel.interfaces.webapp:get_app --factory`."""
    return create_app()
