"""Créditos de consumo y niveles de cuenta.

Reglas de diseño
----------------
* Todo vive en la base de **cuentas** (``<base>.cuentas.db``), nunca en la base
  de cada usuario, y solo se modifica desde el servidor.
* **Rol ≠ nivel.** El rol (`users.role`) decide quién administra; el nivel
  (`credit_plans`) decide créditos, recarga y operaciones permitidas. Ningún
  nivel otorga permisos de administración. La exención de créditos se decide
  por el **rol** admin, leído de la base dentro de cada transacción.
* El saldo (`credit_accounts.balance`) es un resumen; la fuente de verdad es el
  libro `credit_ledger`, al que solo se **agregan** filas (`verify()`).
* Cobro en dos pasos: `reserve()` → `capture()` si terminó bien, `release()` si
  falló o no se ejecutó. Clave única por solicitud contra cobros duplicados.
* Recargas **perezosas**: se calculan al consultar o reservar, dentro de una
  transacción `BEGIN IMMEDIATE` (no hay tareas en segundo plano).
    - `weekly_reset`: cada lunes 00:00 (hora de Chile) el saldo se completa
      hasta el tope; no se acumula.
    - `hourly_regen`: +N por hora hasta el tope; en pausa mientras el saldo
      está en el tope o por encima (créditos adicionales).
    - `unlimited`: solo para cuentas con rol admin.
* Un cambio de nivel nunca entrega créditos: primero se liquida lo pendiente
  del nivel anterior, el saldo se conserva y los relojes de recarga parten
  desde el cambio.
* Interruptores: ``credits_enforced`` (cobro) y ``tier_restrictions_enforced``
  (operaciones por nivel). Ambos parten apagados.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from idata_sentinel.storage import pg

DAY = 86400.0
SCHEMA_VERSION = 2
DEFAULT_TZ = "America/Santiago"

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_costs (
    code TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    cost INTEGER NOT NULL CHECK (cost >= 0),
    provisional INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL,
    updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS credit_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    monthly_allowance INTEGER NOT NULL DEFAULT 0 CHECK (monthly_allowance >= 0),
    daily_limit INTEGER CHECK (daily_limit IS NULL OR daily_limit >= 0),
    weekly_limit INTEGER CHECK (weekly_limit IS NULL OR weekly_limit >= 0),
    monthly_limit INTEGER CHECK (monthly_limit IS NULL OR monthly_limit >= 0),
    max_concurrent INTEGER CHECK (max_concurrent IS NULL OR max_concurrent >= 1),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_role_plans (
    role TEXT PRIMARY KEY,
    plan_id INTEGER NOT NULL REFERENCES credit_plans(id)
);
CREATE TABLE IF NOT EXISTS credit_accounts (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    plan_id INTEGER REFERENCES credit_plans(id),
    balance INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
    monthly_allowance INTEGER CHECK (monthly_allowance IS NULL OR monthly_allowance >= 0),
    allowance_period TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    user_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('grant', 'allowance', 'adjust', 'hold', 'capture', 'release')),
    delta INTEGER NOT NULL,
    balance_after INTEGER NOT NULL CHECK (balance_after >= 0),
    operation TEXT NOT NULL DEFAULT '',
    ref TEXT NOT NULL DEFAULT '',
    actor_id INTEGER,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_credit_ledger_user ON credit_ledger(user_id, at);
CREATE TABLE IF NOT EXISTS credit_holds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    idem_key TEXT NOT NULL UNIQUE,
    operation TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK (amount >= 0),
    ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'held' CHECK (status IN ('held', 'captured', 'released')),
    created_at REAL NOT NULL,
    settled_at REAL
);
CREATE INDEX IF NOT EXISTS idx_credit_holds_user ON credit_holds(user_id, status, created_at);
CREATE TABLE IF NOT EXISTS scan_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    user_id INTEGER,
    kind TEXT NOT NULL,
    mode TEXT NOT NULL,
    modules TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('done', 'error', 'cancelled')),
    seconds REAL NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    module_stats TEXT NOT NULL DEFAULT '{}',
    quoted_cost INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scan_metrics_at ON scan_metrics(at);
CREATE TABLE IF NOT EXISTS credit_tier_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    user_id INTEGER NOT NULL,
    from_plan TEXT NOT NULL,
    to_plan TEXT NOT NULL,
    balance INTEGER NOT NULL,
    actor_id INTEGER,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tier_changes_user ON credit_tier_changes(user_id, at);
CREATE TABLE IF NOT EXISTS credit_plan_features (
    plan_id INTEGER NOT NULL REFERENCES credit_plans(id) ON DELETE CASCADE,
    feature TEXT NOT NULL,
    PRIMARY KEY (plan_id, feature)
);
CREATE TABLE IF NOT EXISTS credit_user_overrides (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('feature', 'cap', 'refill_amount', 'refill_interval_s')),
    key TEXT NOT NULL DEFAULT '',
    value INTEGER NOT NULL,
    reason TEXT NOT NULL,
    actor_id INTEGER,
    created_at REAL NOT NULL,
    expires_at REAL,
    revoked_at REAL,
    revoked_by INTEGER
);
CREATE INDEX IF NOT EXISTS idx_overrides_user ON credit_user_overrides(user_id, kind);
CREATE TABLE IF NOT EXISTS domain_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'revoked')),
    method TEXT,
    created_at REAL NOT NULL,
    verified_at REAL,
    expires_at REAL,
    last_check_at REAL,
    last_result TEXT NOT NULL DEFAULT '',
    UNIQUE (user_id, domain)
);
"""

LEDGER_KINDS = ("grant", "allowance", "adjust", "hold", "capture", "release",
                "renewal", "regen", "exempt", "migration", "initial")

#: Costos iniciales **provisionales** (1 crédito = un análisis pasivo básico).
DEFAULT_COSTS: tuple[tuple[str, str, int], ...] = (
    ("mode:passive", "Base del análisis pasivo", 0),
    ("mode:audit", "Recargo por auditoría autorizada", 2),
    ("module:vuln_identification", "Módulo de vulnerabilidades", 1),
    ("module:asset_inventory", "Módulo de inventario de activos", 1),
    ("module:data_privacy", "Módulo de datos personales", 1),
    ("module:search_visibility", "Módulo de visibilidad en buscadores", 1),
    ("op:rescan_discount_pct", "Descuento por reanálisis (%)", 0),
    ("op:report_pdf", "Informe en PDF", 0),
    ("op:compare_saved_site", "Comparar un sitio ya analizado", 0),
)
UNKNOWN_MODULE_COST = 1
DEFAULT_PLAN = "Estándar"

#: Los tres niveles base. Sus parámetros se editan desde administración; el
#: `code` es estable y es lo único que usa la lógica.
SYSTEM_PLANS: dict[str, dict] = {
    "standard": {"name": "Estándar", "cap": 30, "refill_mode": "weekly_reset", "refill_amount": 30,
                 "refill_interval_s": 7 * 86400, "renewal_weekday": 0, "renewal_time": "00:00"},
    "premium": {"name": "Premium", "cap": 30, "refill_mode": "hourly_regen", "refill_amount": 2,
                "refill_interval_s": 3600, "renewal_weekday": 0, "renewal_time": "00:00"},
    "admin": {"name": "Administrador", "cap": 0, "refill_mode": "unlimited", "refill_amount": 0,
              "refill_interval_s": 0, "renewal_weekday": 0, "renewal_time": "00:00"},
}
REFILL_MODES = {"weekly_reset": "Renovación semanal", "hourly_regen": "Regeneración progresiva",
                "unlimited": "Ilimitado", "none": "Sin recarga automática"}
FEATURES = {"compare": "Comparar sitios", "audit": "Auditoría autorizada"}
PLAN_FEATURES = {"premium": ("compare", "audit"), "admin": ("compare", "audit")}
OVERRIDE_KINDS = {"feature": "Permitir operación", "cap": "Tope de créditos",
                  "refill_amount": "Créditos por recarga", "refill_interval_s": "Intervalo de regeneración (segundos)"}
WEEKDAYS = ("lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo")


class CreditError(Exception):
    """Operación de créditos no permitida (mensaje apto para mostrar)."""


class InsufficientCredits(CreditError):
    pass


class LimitReached(CreditError):
    pass


class FeatureNotAllowed(CreditError):
    pass


@dataclass
class Quote:
    total: int
    lines: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class Hold:
    id: int
    user_id: int
    amount: int
    status: str
    idem_key: str
    exempt: bool = False


# -- calendario ---------------------------------------------------------------

def last_boundary(now: float, *, weekday: int, at: str, tz: str) -> float:
    """Último «<día> HH:MM» (hora local de `tz`) que ya ocurrió. Se construye
    desde la fecha local para que el cambio de horario no corra la hora."""
    zone = ZoneInfo(tz)
    local = datetime.fromtimestamp(now, zone)
    hh, mm = (int(x) for x in at.split(":"))
    day = local.date() - timedelta(days=(local.weekday() - weekday) % 7)
    candidate = datetime(day.year, day.month, day.day, hh, mm, tzinfo=zone)
    if candidate.timestamp() > now:
        day -= timedelta(days=7)
        candidate = datetime(day.year, day.month, day.day, hh, mm, tzinfo=zone)
    return candidate.timestamp()


def next_boundary(now: float, *, weekday: int, at: str, tz: str) -> float:
    zone = ZoneInfo(tz)
    last = datetime.fromtimestamp(last_boundary(now, weekday=weekday, at=at, tz=tz), zone)
    day = last.date() + timedelta(days=7)
    return datetime(day.year, day.month, day.day, last.hour, last.minute, tzinfo=zone).timestamp()


class CreditStore:
    def __init__(self, path: Path | str, *, clock=time.time) -> None:
        self.path = Path(path)
        self.clock = clock
        #: Con IDATA_SENTINEL_DATABASE_URL, en PostgreSQL. El esquema (ya en v2) lo
        #: crea esquema_supabase.sql; la migración de SQLite no se ejecuta allí.
        self._pg = pg.database_url()
        if self._pg:
            pg.check_schema(self._pg)
        now = self.clock()
        with self._read() as conn:
            conn.executescript(SCHEMA)  # fuera de la transacción: executescript confirma por su cuenta
        with self._tx() as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO credit_costs (code, label, cost, provisional, updated_at)"
                " VALUES (?, ?, ?, 1, ?)", [(c, label, cost, now) for c, label, cost in DEFAULT_COSTS],
            )
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('credits_enforced', '0')")
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('tier_restrictions_enforced', '0')")
            self._migrate(conn, now)

    # -- conexión -------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        if self._pg:
            return pg.connect(self._pg, implicit_tx=False)  # type: ignore[return-value]
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _tx(self):
        """Transacción exclusiva para escribir: serializa los cambios de saldo."""
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def _read(self):
        return closing(self._connect())

    # -- migración v2 (niveles) ----------------------------------------------

    @staticmethod
    def _columns(conn, table: str) -> set[str]:
        return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}

    def _migrate(self, conn, now: float) -> None:
        row = conn.execute("SELECT value FROM settings WHERE key = 'credits_schema'").fetchone()
        if row and int(row["value"]) >= SCHEMA_VERSION:
            return
        # 1) Columnas nuevas (ADD COLUMN no toca las filas existentes).
        plan_cols = self._columns(conn, "credit_plans")
        for col, ddl in (("code", "TEXT"), ("cap", "INTEGER NOT NULL DEFAULT 30"),
                         ("refill_mode", "TEXT NOT NULL DEFAULT 'weekly_reset'"),
                         ("refill_amount", "INTEGER NOT NULL DEFAULT 30"),
                         ("refill_interval_s", "INTEGER NOT NULL DEFAULT 604800"),
                         ("renewal_weekday", "INTEGER NOT NULL DEFAULT 0"),
                         ("renewal_time", "TEXT NOT NULL DEFAULT '00:00'"),
                         ("timezone", f"TEXT NOT NULL DEFAULT '{DEFAULT_TZ}'"),
                         ("system", "INTEGER NOT NULL DEFAULT 0")):
            if col not in plan_cols:
                conn.execute(f"ALTER TABLE credit_plans ADD COLUMN {col} {ddl}")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_credit_plans_code ON credit_plans(code)")
        acc_cols = self._columns(conn, "credit_accounts")
        for col, ddl in (("regen_anchor", "REAL"), ("renewal_anchor", "REAL"),
                         ("initial_granted", "INTEGER NOT NULL DEFAULT 0")):
            if col not in acc_cols:
                conn.execute(f"ALTER TABLE credit_accounts ADD COLUMN {col} {ddl}")
        hold_cols = self._columns(conn, "credit_holds")
        for col, ddl in (("exempt", "INTEGER NOT NULL DEFAULT 0"), ("quoted", "INTEGER NOT NULL DEFAULT 0")):
            if col not in hold_cols:
                conn.execute(f"ALTER TABLE credit_holds ADD COLUMN {col} {ddl}")

        # 2) Libro: se amplían los tipos permitidos copiando TODAS las filas con su id.
        before = conn.execute("SELECT COUNT(*), COALESCE(SUM(delta), 0) FROM credit_ledger").fetchone()
        kinds = ", ".join(f"'{k}'" for k in LEDGER_KINDS)
        conn.execute(f"""CREATE TABLE credit_ledger_v2 (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, user_id INTEGER NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ({kinds})), delta INTEGER NOT NULL,
            balance_after INTEGER NOT NULL CHECK (balance_after >= 0), operation TEXT NOT NULL DEFAULT '',
            ref TEXT NOT NULL DEFAULT '', actor_id INTEGER, reason TEXT NOT NULL DEFAULT '')""")
        conn.execute("INSERT INTO credit_ledger_v2 (id, at, user_id, kind, delta, balance_after, operation, ref,"
                     " actor_id, reason) SELECT id, at, user_id, kind, delta, balance_after, operation, ref,"
                     " actor_id, reason FROM credit_ledger")
        conn.execute("DROP TABLE credit_ledger")
        conn.execute("ALTER TABLE credit_ledger_v2 RENAME TO credit_ledger")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_credit_ledger_user ON credit_ledger(user_id, at)")
        after = conn.execute("SELECT COUNT(*), COALESCE(SUM(delta), 0) FROM credit_ledger").fetchone()
        if tuple(before) != tuple(after):
            raise RuntimeError("La copia del historial de créditos no coincide; se cancela la migración.")

        # 3) Los tres niveles base (el «Estándar» existente se conserva y se completa).
        old_plans = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM credit_plans")}
        plan_ids: dict[str, int] = {}
        for code, p in SYSTEM_PLANS.items():
            row = conn.execute("SELECT id FROM credit_plans WHERE code = ?", (code,)).fetchone()
            if row is None and code == "standard":
                row = conn.execute("SELECT id FROM credit_plans WHERE name = ?", (DEFAULT_PLAN,)).fetchone()
            values = (code, p["cap"], p["refill_mode"], p["refill_amount"], p["refill_interval_s"],
                      p["renewal_weekday"], p["renewal_time"], DEFAULT_TZ)
            if row is not None:
                conn.execute("UPDATE credit_plans SET code = ?, cap = ?, refill_mode = ?, refill_amount = ?,"
                             " refill_interval_s = ?, renewal_weekday = ?, renewal_time = ?, timezone = ?,"
                             " system = 1, updated_at = ? WHERE id = ?", (*values, now, row["id"]))
                plan_ids[code] = row["id"]
            else:
                name = p["name"]
                if conn.execute("SELECT 1 FROM credit_plans WHERE name = ?", (name,)).fetchone():
                    name += " (sistema)"
                plan_ids[code] = conn.execute(
                    "INSERT INTO credit_plans (name, monthly_allowance, created_at, updated_at, code, cap,"
                    " refill_mode, refill_amount, refill_interval_s, renewal_weekday, renewal_time, timezone,"
                    " system) VALUES (?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)", (name, now, now, *values)).lastrowid
        for code, feats in PLAN_FEATURES.items():
            for feat in feats:
                conn.execute("INSERT OR IGNORE INTO credit_plan_features (plan_id, feature) VALUES (?, ?)",
                             (plan_ids[code], feat))
        for role, code in (("user", "standard"), ("admin", "admin")):
            conn.execute("INSERT INTO credit_role_plans (role, plan_id) VALUES (?, ?)"
                         " ON CONFLICT(role) DO UPDATE SET plan_id = excluded.plan_id", (role, plan_ids[code]))

        # 4) Cuentas existentes: la mesada se reemplaza por el nivel; el saldo se conserva.
        for acc in conn.execute("SELECT a.*, u.role FROM credit_accounts a JOIN users u ON u.id = a.user_id").fetchall():
            is_admin = acc["role"] == "admin"
            target = plan_ids["admin"] if is_admin else (
                acc["plan_id"] if acc["plan_id"] and acc["plan_id"] not in plan_ids.values()
                else plan_ids["standard"])
            from_label = ("Mesada mensual (fase 2)" if acc["monthly_allowance"] is not None
                          else old_plans.get(acc["plan_id"], "—") + " (fase 2)")
            had_credits = conn.execute("SELECT 1 FROM credit_ledger WHERE user_id = ? AND kind IN"
                                       " ('grant', 'allowance')", (acc["user_id"],)).fetchone() is not None
            conn.execute("UPDATE credit_accounts SET plan_id = ?, regen_anchor = ?, renewal_anchor = ?,"
                         " initial_granted = 1, updated_at = ? WHERE user_id = ?",
                         (target, now, now, now, acc["user_id"]))
            to_name = conn.execute("SELECT name FROM credit_plans WHERE id = ?", (target,)).fetchone()["name"]
            self._move(conn, acc["user_id"], "migration", 0, reason=f"{from_label} reemplazada por nivel {to_name}")
            if not is_admin and not had_credits:
                cap = conn.execute("SELECT cap FROM credit_plans WHERE id = ?", (target,)).fetchone()["cap"]
                missing = cap - acc["balance"]
                if missing > 0:
                    self._move(conn, acc["user_id"], "initial", missing, reason="Créditos iniciales del nivel")
            conn.execute("INSERT INTO credit_tier_changes (at, user_id, from_plan, to_plan, balance, actor_id, reason)"
                         " VALUES (?, ?, ?, ?, ?, NULL, 'Migración a niveles de cuenta')",
                         (now, acc["user_id"], from_label, to_name,
                          conn.execute("SELECT balance FROM credit_accounts WHERE user_id = ?",
                                       (acc["user_id"],)).fetchone()[0]))
        # 5) Comprobación final: cada saldo cuadra con su historial. Si no, se revierte todo.
        for acc in conn.execute("SELECT user_id, balance FROM credit_accounts").fetchall():
            total = conn.execute("SELECT COALESCE(SUM(delta), 0) FROM credit_ledger WHERE user_id = ?",
                                 (acc["user_id"],)).fetchone()[0]
            if total != acc["balance"]:
                raise RuntimeError("Un saldo no cuadra con su historial; se cancela la migración.")
        conn.execute("INSERT INTO settings (key, value) VALUES ('credits_schema', ?)"
                     " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(SCHEMA_VERSION),))

    # -- interruptores ------------------------------------------------------------

    def _setting(self, key: str) -> bool:
        with self._read() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return bool(row) and row["value"] == "1"

    def enforced(self) -> bool:
        return self._setting("credits_enforced")

    def restrictions_enforced(self) -> bool:
        return self._setting("tier_restrictions_enforced")

    SWITCHES = ("credits_enforced", "tier_restrictions_enforced")

    def set_switch(self, key: str, on: bool) -> None:
        """Enciende o apaga un interruptor (solo administración; queda en el registro de seguridad)."""
        if key not in self.SWITCHES:
            raise CreditError("Interruptor desconocido.")
        with self._tx() as conn:
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                         " ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, "1" if on else "0"))

    # -- costos y cotización -------------------------------------------------

    def costs(self) -> dict[str, dict]:
        order = {code: i for i, (code, _, _) in enumerate(DEFAULT_COSTS)}
        with self._read() as conn:
            rows = sorted(conn.execute("SELECT * FROM credit_costs"), key=lambda r: (order.get(r["code"], 99), r["code"]))
        return {r["code"]: dict(r) for r in rows}

    def set_cost(self, code: str, cost: int, *, actor_id: int) -> None:
        if not isinstance(cost, int) or cost < 0 or cost > 100_000:
            raise CreditError("El costo debe ser un número entero entre 0 y 100000.")
        if code == "op:rescan_discount_pct" and cost > 100:
            raise CreditError("El descuento no puede superar el 100 %.")
        with self._tx() as conn:
            done = conn.execute(
                "UPDATE credit_costs SET cost = ?, provisional = 0, updated_at = ?, updated_by = ?"
                " WHERE code = ?", (cost, self.clock(), actor_id, code),
            ).rowcount
        if not done:
            raise CreditError("Operación desconocida.")

    def quote(self, *, mode: str, modules: list[str], rescan: bool = False) -> Quote:
        """Costo de un análisis: base del modo + peso de cada módulo, menos el
        descuento por reanálisis. `modules` es la lista efectiva (del servidor)."""
        costs = self.costs()
        mode_code = "mode:audit" if mode == "audit" else "mode:passive"
        lines = [(costs[mode_code]["label"], costs[mode_code]["cost"])]
        for name in dict.fromkeys(modules):
            row = costs.get(f"module:{name}")
            lines.append((row["label"] if row else name, row["cost"] if row else UNKNOWN_MODULE_COST))
        total = sum(c for _, c in lines)
        pct = costs["op:rescan_discount_pct"]["cost"] if rescan else 0
        if pct:
            discount = total * min(pct, 100) // 100
            lines.append((costs["op:rescan_discount_pct"]["label"], -discount))
            total -= discount
        return Quote(total=max(0, total), lines=lines)

    # -- cuentas, nivel efectivo y recargas ------------------------------------

    @staticmethod
    def _role(conn, user_id: int) -> str | None:
        row = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
        return row["role"] if row else None

    def _ensure(self, conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()
        if row is not None:
            return row
        role = self._role(conn, user_id)
        if role is None:
            raise CreditError("La cuenta no existe.")
        plan = conn.execute("SELECT p.* FROM credit_role_plans r JOIN credit_plans p ON p.id = r.plan_id"
                            " WHERE r.role = ?", (role,)).fetchone()
        now = self.clock()
        conn.execute("INSERT INTO credit_accounts (user_id, plan_id, balance, updated_at, regen_anchor,"
                     " renewal_anchor, initial_granted) VALUES (?, ?, 0, ?, ?, ?, 0)",
                     (user_id, plan["id"] if plan else None, now, now, now))
        # Créditos iniciales: una sola vez por cuenta (marca `initial_granted`).
        if plan is not None and role != "admin" and plan["refill_mode"] != "unlimited" and plan["cap"] > 0:
            self._move(conn, user_id, "initial", plan["cap"], reason=f"Créditos iniciales del nivel {plan['name']}")
        conn.execute("UPDATE credit_accounts SET initial_granted = 1 WHERE user_id = ?", (user_id,))
        return conn.execute("SELECT * FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()

    def _active_overrides(self, conn, user_id: int, now: float) -> list[sqlite3.Row]:
        return conn.execute("SELECT * FROM credit_user_overrides WHERE user_id = ? AND revoked_at IS NULL"
                            " AND (expires_at IS NULL OR expires_at > ?) ORDER BY id", (user_id, now)).fetchall()

    def _params(self, conn, account: sqlite3.Row, now: float) -> dict:
        """Parámetros efectivos: los del nivel, con las excepciones vigentes encima."""
        plan = conn.execute("SELECT * FROM credit_plans WHERE id = ?", (account["plan_id"],)).fetchone()
        if plan is None:
            return {"plan": None, "name": "—", "code": None, "cap": 0, "mode": "none", "amount": 0,
                    "interval": 0, "weekday": 0, "time": "00:00", "tz": DEFAULT_TZ}
        params = {"plan": plan, "name": plan["name"], "code": plan["code"], "cap": plan["cap"],
                  "mode": plan["refill_mode"], "amount": plan["refill_amount"], "interval": plan["refill_interval_s"],
                  "weekday": plan["renewal_weekday"], "time": plan["renewal_time"], "tz": plan["timezone"]}
        for o in self._active_overrides(conn, account["user_id"], now):
            if o["kind"] == "cap":
                params["cap"] = o["value"]
            elif o["kind"] == "refill_amount":
                params["amount"] = o["value"]
            elif o["kind"] == "refill_interval_s":
                params["interval"] = o["value"]
        return params

    def _refill(self, conn, user_id: int, *, now: float | None = None) -> sqlite3.Row:
        """Aplica la renovación o regeneración pendiente. Idempotente."""
        now = self.clock() if now is None else now
        account = self._ensure(conn, user_id)
        if self._role(conn, user_id) == "admin":
            return account
        p = self._params(conn, account, now)
        balance, cap = account["balance"], p["cap"]
        if p["mode"] == "weekly_reset":
            boundary = last_boundary(now, weekday=p["weekday"], at=p["time"], tz=p["tz"])
            if (account["renewal_anchor"] or 0) < boundary:
                conn.execute("UPDATE credit_accounts SET renewal_anchor = ? WHERE user_id = ?", (now, user_id))
                if balance < cap:
                    self._move(conn, user_id, "renewal", cap - balance, reason="Renovación semanal")
        elif p["mode"] == "hourly_regen" and p["interval"] > 0 and p["amount"] > 0:
            anchor = account["regen_anchor"] or now
            if balance >= cap:
                anchor = now  # en pausa: el tiempo en el tope no se acumula
            else:
                units = int((now - anchor) // p["interval"])
                if units > 0:
                    add = min(units * p["amount"], cap - balance)
                    self._move(conn, user_id, "regen", add, reason="Regeneración por hora")
                    anchor = now if balance + add >= cap else anchor + units * p["interval"]
            conn.execute("UPDATE credit_accounts SET regen_anchor = ? WHERE user_id = ?", (anchor, user_id))
        return conn.execute("SELECT * FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()

    def _move(self, conn, user_id: int, kind: str, delta: int, *, operation: str = "", ref: str = "",
              actor_id: int | None = None, reason: str = "") -> int:
        balance = conn.execute("SELECT balance FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()[0]
        after = balance + delta
        if after < 0:
            raise InsufficientCredits("No tienes créditos suficientes para esta operación.")
        conn.execute("UPDATE credit_accounts SET balance = ?, updated_at = ? WHERE user_id = ?",
                     (after, self.clock(), user_id))
        conn.execute(
            "INSERT INTO credit_ledger (at, user_id, kind, delta, balance_after, operation, ref, actor_id, reason)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.clock(), user_id, kind, delta, after, operation, ref, actor_id, reason[:300]),
        )
        return after

    def balance(self, user_id: int) -> int:
        with self._tx() as conn:
            return self._refill(conn, user_id)["balance"]

    def refresh(self, user_id: int) -> None:
        with self._tx() as conn:
            self._refill(conn, user_id)

    def grant(self, user_id: int, amount: int, *, actor_id: int, reason: str, kind: str = "grant") -> int:
        """Créditos adicionales (pueden superar el tope) o retiro (`adjust`, negativo).
        Solo desde rutas de administración; el motivo es obligatorio."""
        if kind not in ("grant", "adjust") or not isinstance(amount, int):
            raise CreditError("Movimiento no válido.")
        if kind == "grant" and amount <= 0:
            raise CreditError("La cantidad debe ser mayor que cero.")
        if amount == 0 or abs(amount) > 10_000_000:
            raise CreditError("Cantidad fuera de rango.")
        if not reason.strip():
            raise CreditError("Indica el motivo del movimiento.")
        with self._tx() as conn:
            self._refill(conn, user_id)
            return self._move(conn, user_id, kind, amount, actor_id=actor_id, reason=reason.strip())

    # -- niveles -------------------------------------------------------------------

    def plans(self) -> list[dict]:
        with self._read() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM credit_plans ORDER BY system DESC, id")]
            feats = conn.execute("SELECT plan_id, feature FROM credit_plan_features").fetchall()
        for r in rows:
            r["features"] = sorted(f["feature"] for f in feats if f["plan_id"] == r["id"])
        return rows

    def plan_by_code(self, code: str) -> dict | None:
        return next((p for p in self.plans() if p["code"] == code), None)

    def role_plans(self) -> dict[str, int]:
        with self._read() as conn:
            return {r["role"]: r["plan_id"] for r in conn.execute("SELECT * FROM credit_role_plans")}

    def set_user_plan(self, user_id: int, plan_id: int, *, actor_id: int | None = None, reason: str = "") -> None:
        """Cambia el nivel sin entregar créditos: se liquida lo pendiente del nivel
        anterior, se conserva el saldo y los relojes de recarga parten ahora."""
        if not reason.strip():
            raise CreditError("Indica el motivo del cambio de nivel.")
        now = self.clock()
        with self._tx() as conn:
            target = conn.execute("SELECT * FROM credit_plans WHERE id = ?", (plan_id,)).fetchone()
            if target is None:
                raise CreditError("El nivel de acceso no existe.")
            role = self._role(conn, user_id)
            if role is None:
                raise CreditError("La cuenta no existe.")
            if (target["refill_mode"] == "unlimited") != (role == "admin"):
                raise CreditError("El nivel Administrador corresponde solo a cuentas con rol de administración,"
                                  " y esas cuentas no usan otros niveles.")
            account = self._refill(conn, user_id, now=now)
            current = conn.execute("SELECT name FROM credit_plans WHERE id = ?", (account["plan_id"],)).fetchone()
            if account["plan_id"] == plan_id:
                return
            # La semana en curso se da por renovada: cambiar de nivel no adelanta la renovación.
            conn.execute("UPDATE credit_accounts SET plan_id = ?, regen_anchor = ?, renewal_anchor = ?,"
                         " updated_at = ? WHERE user_id = ?", (plan_id, now, now, now, user_id))
            conn.execute("INSERT INTO credit_tier_changes (at, user_id, from_plan, to_plan, balance, actor_id, reason)"
                         " VALUES (?, ?, ?, ?, ?, ?, ?)", (now, user_id, current["name"] if current else "—",
                                                          target["name"], account["balance"], actor_id, reason[:300]))

    def save_plan(self, *, plan_id: int | None, name: str, cap: int, refill_mode: str, refill_amount: int,
                  refill_interval_s: int, renewal_weekday: int, renewal_time: str,
                  daily_limit: int | None = None, weekly_limit: int | None = None,
                  monthly_limit: int | None = None, max_concurrent: int | None = None,
                  features: tuple[str, ...] = ()) -> int:
        name = " ".join(name.split())[:40]
        if not name:
            raise CreditError("El nivel necesita un nombre.")
        if refill_mode not in REFILL_MODES:
            raise CreditError("Tipo de recarga desconocido.")
        nums = (cap, refill_amount, daily_limit, weekly_limit, monthly_limit)
        if any(v is not None and not 0 <= v <= 10_000_000 for v in nums):
            raise CreditError("Los montos deben ser números enteros entre 0 y 10000000.")
        if refill_mode == "hourly_regen" and not 60 <= refill_interval_s <= 30 * 86400:
            raise CreditError("El intervalo de regeneración debe estar entre 60 segundos y 30 días.")
        if not 0 <= renewal_weekday <= 6 or not _valid_hhmm(renewal_time):
            raise CreditError("Día u hora de renovación no válidos.")
        if max_concurrent is not None and not 1 <= max_concurrent <= 50:
            raise CreditError("Las operaciones simultáneas deben estar entre 1 y 50.")
        if any(f not in FEATURES for f in features):
            raise CreditError("Operación desconocida.")
        now = self.clock()
        try:
            with self._tx() as conn:
                if plan_id is not None:
                    current = conn.execute("SELECT * FROM credit_plans WHERE id = ?", (plan_id,)).fetchone()
                    if current is None:
                        raise CreditError("El nivel de acceso no existe.")
                    # Los niveles base no cambian de tipo: Administrador sigue ilimitado y
                    # ningún otro puede volverse ilimitado (eso es exclusivo del rol admin).
                    if current["code"] and refill_mode != current["refill_mode"]:
                        raise CreditError("El tipo de recarga de los niveles base no se puede cambiar.")
                if refill_mode == "unlimited" and (plan_id is None or current["code"] != "admin"):
                    raise CreditError("Solo el nivel Administrador es ilimitado.")
                values = (name, cap, refill_mode, refill_amount, refill_interval_s, renewal_weekday, renewal_time,
                          daily_limit, weekly_limit, monthly_limit, max_concurrent)
                if plan_id is None:
                    plan_id = conn.execute(
                        "INSERT INTO credit_plans (name, cap, refill_mode, refill_amount, refill_interval_s,"
                        " renewal_weekday, renewal_time, daily_limit, weekly_limit, monthly_limit, max_concurrent,"
                        " monthly_allowance, timezone, system, created_at, updated_at)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)",
                        (*values, DEFAULT_TZ, now, now)).lastrowid
                else:
                    conn.execute(
                        "UPDATE credit_plans SET name = ?, cap = ?, refill_mode = ?, refill_amount = ?,"
                        " refill_interval_s = ?, renewal_weekday = ?, renewal_time = ?, daily_limit = ?,"
                        " weekly_limit = ?, monthly_limit = ?, max_concurrent = ?, updated_at = ? WHERE id = ?",
                        (*values, now, plan_id))
                if refill_mode != "unlimited":
                    conn.execute("DELETE FROM credit_plan_features WHERE plan_id = ?", (plan_id,))
                    conn.executemany("INSERT INTO credit_plan_features (plan_id, feature) VALUES (?, ?)",
                                     [(plan_id, f) for f in features])
                return plan_id
        except sqlite3.IntegrityError:
            raise CreditError("Ya existe un nivel con ese nombre.") from None

    def set_role_plan(self, role: str, plan_id: int) -> None:
        if role not in ("user", "admin"):
            raise CreditError("Rol desconocido.")
        with self._tx() as conn:
            plan = conn.execute("SELECT * FROM credit_plans WHERE id = ?", (plan_id,)).fetchone()
            if plan is None:
                raise CreditError("El nivel de acceso no existe.")
            if (plan["refill_mode"] == "unlimited") != (role == "admin"):
                raise CreditError("El rol de administración usa el nivel Administrador, y solo ese rol.")
            conn.execute("INSERT INTO credit_role_plans (role, plan_id) VALUES (?, ?)"
                         " ON CONFLICT(role) DO UPDATE SET plan_id = excluded.plan_id", (role, plan_id))

    def tier_changes(self, user_id: int | None = None, *, limit: int = 100) -> list[dict]:
        sql, args = "SELECT * FROM credit_tier_changes", ()
        if user_id is not None:
            sql, args = sql + " WHERE user_id = ?", (user_id,)
        with self._read() as conn:
            return [dict(r) for r in conn.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))]

    # -- permisos por nivel y excepciones ----------------------------------------

    def allowed(self, user_id: int, feature: str) -> bool:
        """¿Puede usar esta operación? Rol admin siempre; si no, nivel o excepción vigente."""
        now = self.clock()
        with self._read() as conn:
            role = self._role(conn, user_id)
            if role == "admin":
                return True
            account = conn.execute("SELECT plan_id FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()
            role_plan = conn.execute("SELECT plan_id FROM credit_role_plans WHERE role = ?", (role,)).fetchone()
            plan_id = account["plan_id"] if account else (role_plan["plan_id"] if role_plan else None)
            if conn.execute("SELECT 1 FROM credit_plan_features WHERE plan_id = ? AND feature = ?",
                            (plan_id, feature)).fetchone():
                return True
            return conn.execute("SELECT 1 FROM credit_user_overrides WHERE user_id = ? AND kind = 'feature' AND key = ?"
                                " AND value = 1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
                                (user_id, feature, now)).fetchone() is not None

    def add_override(self, user_id: int, *, kind: str, key: str = "", value: int, reason: str, actor_id: int,
                     days: int | None = None) -> int:
        if kind not in OVERRIDE_KINDS:
            raise CreditError("Tipo de excepción desconocido.")
        if kind == "feature" and key not in FEATURES:
            raise CreditError("Operación desconocida.")
        if kind != "feature":
            key = ""
        if not isinstance(value, int) or not 0 <= value <= 10_000_000:
            raise CreditError("Valor fuera de rango.")
        if kind == "refill_interval_s" and value < 60:
            raise CreditError("El intervalo mínimo es de 60 segundos.")
        if days is not None and not 1 <= days <= 365:
            raise CreditError("La duración debe estar entre 1 y 365 días.")
        if not reason.strip():
            raise CreditError("Indica el motivo de la excepción.")
        now = self.clock()
        with self._tx() as conn:
            if self._role(conn, user_id) is None:
                raise CreditError("La cuenta no existe.")
            self._refill(conn, user_id, now=now)  # liquida con los parámetros anteriores
            return conn.execute(
                "INSERT INTO credit_user_overrides (user_id, kind, key, value, reason, actor_id, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, kind, key, value, reason.strip()[:300], actor_id, now,
                 now + days * DAY if days else None)).lastrowid

    def revoke_override(self, override_id: int, *, actor_id: int) -> bool:
        now = self.clock()
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM credit_user_overrides WHERE id = ?", (override_id,)).fetchone()
            if row is None or row["revoked_at"] is not None:
                return False
            self._refill(conn, row["user_id"], now=now)
            conn.execute("UPDATE credit_user_overrides SET revoked_at = ?, revoked_by = ? WHERE id = ?",
                         (now, actor_id, override_id))
            return True

    def overrides(self, user_id: int | None = None) -> list[dict]:
        now = self.clock()
        sql, args = "SELECT * FROM credit_user_overrides", ()
        if user_id is not None:
            sql, args = sql + " WHERE user_id = ?", (user_id,)
        with self._read() as conn:
            rows = [dict(r) for r in conn.execute(sql + " ORDER BY id DESC", args)]
        for r in rows:
            r["active"] = r["revoked_at"] is None and (r["expires_at"] is None or r["expires_at"] > now)
            r["state"] = ("Revocada" if r["revoked_at"] else "Vencida" if not r["active"] else "Vigente")
            r["days_left"] = (max(0, int((r["expires_at"] - now) // DAY)) if r["expires_at"] and r["active"] else None)
        return rows

    # -- reservas --------------------------------------------------------------

    @staticmethod
    def _spent_since(conn, user_id: int, since: float) -> int:
        return conn.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM credit_holds"
            " WHERE user_id = ? AND status IN ('held', 'captured') AND exempt = 0 AND created_at >= ?",
            (user_id, since)).fetchone()[0]

    def reserve(self, user_id: int, amount: int, *, operation: str, idem_key: str, ref: str = "") -> Hold:
        if not idem_key or len(idem_key) > 128 or amount < 0:
            raise CreditError("Solicitud no válida.")
        now = self.clock()
        with self._tx() as conn:
            existing = conn.execute("SELECT * FROM credit_holds WHERE idem_key = ?", (idem_key,)).fetchone()
            if existing is not None:
                if existing["user_id"] != user_id:
                    raise CreditError("Solicitud no válida.")
                return self._hold(existing)  # misma solicitud repetida: no se cobra otra vez
            account = self._refill(conn, user_id, now=now)
            if self._role(conn, user_id) == "admin":
                # Exenta: se registra con su costo para las estadísticas, sin tocar el saldo.
                cur = conn.execute(
                    "INSERT INTO credit_holds (user_id, idem_key, operation, amount, ref, created_at, exempt, quoted)"
                    " VALUES (?, ?, ?, 0, ?, ?, 1, ?)", (user_id, idem_key, operation, ref, now, amount))
                self._move(conn, user_id, "exempt", 0, operation=operation, ref=ref, reason=f"costo {amount}")
                return Hold(id=cur.lastrowid, user_id=user_id, amount=0, status="held", idem_key=idem_key, exempt=True)
            plan = conn.execute("SELECT * FROM credit_plans WHERE id = ?", (account["plan_id"],)).fetchone()
            if plan is not None:
                if plan["max_concurrent"] is not None:
                    running = conn.execute("SELECT COUNT(*) FROM credit_holds WHERE user_id = ? AND status = 'held'",
                                           (user_id,)).fetchone()[0]
                    if running >= plan["max_concurrent"]:
                        raise LimitReached("Ya tienes el máximo de operaciones en curso. Espera a que terminen.")
                for col, window, label in (("daily_limit", DAY, "diario"), ("weekly_limit", 7 * DAY, "semanal"),
                                           ("monthly_limit", 30 * DAY, "mensual")):
                    limit = plan[col]
                    if limit is not None and self._spent_since(conn, user_id, now - window) + amount > limit:
                        raise LimitReached(f"Esta operación supera tu límite {label} de {limit} créditos.")
            self._move(conn, user_id, "hold", -amount, operation=operation, ref=ref)
            cur = conn.execute(
                "INSERT INTO credit_holds (user_id, idem_key, operation, amount, ref, created_at, exempt, quoted)"
                " VALUES (?, ?, ?, ?, ?, ?, 0, ?)", (user_id, idem_key, operation, amount, ref, now, amount))
            return Hold(id=cur.lastrowid, user_id=user_id, amount=amount, status="held", idem_key=idem_key)

    @staticmethod
    def _hold(row: sqlite3.Row) -> Hold:
        return Hold(id=row["id"], user_id=row["user_id"], amount=row["amount"], status=row["status"],
                    idem_key=row["idem_key"], exempt=bool(row["exempt"]))

    def capture(self, hold_id: int) -> bool:
        """La operación terminó bien: la reserva queda cobrada."""
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM credit_holds WHERE id = ?", (hold_id,)).fetchone()
            if row is None or row["status"] != "held":
                return False
            conn.execute("UPDATE credit_holds SET status = 'captured', settled_at = ? WHERE id = ?",
                         (self.clock(), hold_id))
            if not row["exempt"]:
                self._move(conn, row["user_id"], "capture", 0, operation=row["operation"], ref=row["ref"])
            return True

    def release(self, hold_id: int, *, reason: str = "") -> bool:
        """La operación no se completó: se devuelve todo lo reservado."""
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM credit_holds WHERE id = ?", (hold_id,)).fetchone()
            if row is None or row["status"] != "held":
                return False
            conn.execute("UPDATE credit_holds SET status = 'released', settled_at = ? WHERE id = ?",
                         (self.clock(), hold_id))
            if not row["exempt"]:
                self._move(conn, row["user_id"], "release", row["amount"], operation=row["operation"],
                           ref=row["ref"], reason=reason)
            return True

    def release_stale(self, *, older_than_seconds: float = 0) -> int:
        """Devuelve reservas que quedaron abiertas (p. ej. tras reiniciar el servidor)."""
        with self._read() as conn:
            ids = [r[0] for r in conn.execute(
                "SELECT id FROM credit_holds WHERE status = 'held' AND created_at <= ?",
                (self.clock() - older_than_seconds,))]
        return sum(1 for i in ids if self.release(i, reason="operación interrumpida"))

    def verify(self, user_id: int) -> bool:
        """El saldo guardado coincide con la suma del libro de movimientos."""
        with self._read() as conn:
            acc = conn.execute("SELECT balance FROM credit_accounts WHERE user_id = ?", (user_id,)).fetchone()
            total = conn.execute("SELECT COALESCE(SUM(delta), 0) FROM credit_ledger WHERE user_id = ?",
                                 (user_id,)).fetchone()[0]
        return (acc["balance"] if acc else 0) == total

    def verify_all(self) -> list[int]:
        """Cuentas cuyo saldo no cuadra (debería ser una lista vacía)."""
        with self._read() as conn:
            ids = [r[0] for r in conn.execute("SELECT user_id FROM credit_accounts")]
        return [i for i in ids if not self.verify(i)]

    # -- consultas para los paneles ---------------------------------------------

    @staticmethod
    def month_start(now: float, tz: str = DEFAULT_TZ) -> float:
        local = datetime.fromtimestamp(now, ZoneInfo(tz))
        return datetime(local.year, local.month, 1, tzinfo=ZoneInfo(tz)).timestamp()

    def summary(self, user_id: int) -> dict:
        """Lo que ve el usuario: nivel, saldo, consumo del mes y próxima recarga."""
        now = self.clock()
        since = self.month_start(now)
        with self._tx() as conn:
            account = self._refill(conn, user_id, now=now)
            is_admin = self._role(conn, user_id) == "admin"
            p = self._params(conn, account, now)
            used = conn.execute("SELECT COALESCE(SUM(amount), 0) FROM credit_holds WHERE user_id = ?"
                                " AND status = 'captured' AND exempt = 0 AND created_at >= ?", (user_id, since)).fetchone()[0]
            reserved = conn.execute("SELECT COALESCE(SUM(amount), 0) FROM credit_holds WHERE user_id = ?"
                                    " AND status = 'held' AND exempt = 0", (user_id,)).fetchone()[0]
            estimated = conn.execute("SELECT COALESCE(SUM(quoted_cost), 0), COUNT(*) FROM scan_metrics"
                                     " WHERE user_id = ? AND outcome = 'done' AND at >= ?", (user_id, since)).fetchone()
        balance, cap = account["balance"], p["cap"]
        nxt = None
        if is_admin:
            nxt = {"text": "Créditos ilimitados: tus operaciones no descuentan saldo."}
        elif p["mode"] == "weekly_reset":
            at = next_boundary(now, weekday=p["weekday"], at=p["time"], tz=p["tz"])
            nxt = {"at": at, "text": (f"Tu saldo se completará hasta {cap} el {WEEKDAYS[p['weekday']]} a las {p['time']}"
                                      " (hora de Chile)." if balance < cap else
                                      f"Tienes el máximo. La próxima renovación es el {WEEKDAYS[p['weekday']]} a las {p['time']}.")}
        elif p["mode"] == "hourly_regen":
            if balance >= cap:
                nxt = {"text": "Regeneración en pausa: tu saldo está en el máximo" +
                               (" (tienes créditos adicionales)." if balance > cap else ".")}
            else:
                at = (account["regen_anchor"] or now) + p["interval"]
                nxt = {"at": at, "minutes": max(1, int((at - now + 59) // 60)),
                       "text": f"+{p['amount']} créditos en {max(1, int((at - now + 59) // 60))} min, hasta llegar a {cap}."}
        total = used + balance + reserved
        return {"balance": balance, "used": used, "reserved": reserved, "cap": cap,
                "percent": round(100 * used / total) if total else 0, "unlimited": is_admin,
                "plan": "Administrador" if is_admin else p["name"], "plan_code": "admin" if is_admin else p["code"],
                "plan_id": account["plan_id"], "mode": "unlimited" if is_admin else p["mode"],
                "next": nxt, "extra": max(0, balance - cap) if not is_admin else 0,
                "estimated": estimated[0], "estimated_runs": estimated[1]}

    def overview(self, user_ids: list[int]) -> dict:
        rows = {uid: self.summary(uid) for uid in user_ids}
        return {"users": rows, "balance": sum(r["balance"] for r in rows.values() if not r["unlimited"])}

    def stats(self, *, since: float | None = None) -> dict:
        """Estadísticas del período. El consumo real (cobrado) y las operaciones
        exentas de administración se informan **por separado**."""
        now = self.clock()
        since = self.month_start(now) if since is None else since
        with self._read() as conn:
            real = conn.execute("SELECT COUNT(*), COALESCE(SUM(amount), 0) FROM credit_holds WHERE status = 'captured'"
                                " AND exempt = 0 AND created_at >= ?", (since,)).fetchone()
            refunds = conn.execute("SELECT COUNT(*), COALESCE(SUM(amount), 0) FROM credit_holds WHERE status = 'released'"
                                   " AND exempt = 0 AND created_at >= ?", (since,)).fetchone()
            exempt = conn.execute("SELECT COUNT(*), COALESCE(SUM(quoted), 0) FROM credit_holds WHERE status = 'captured'"
                                  " AND exempt = 1 AND created_at >= ?", (since,)).fetchone()
            by_op = [dict(r) for r in conn.execute(
                "SELECT operation, exempt, COUNT(*) AS n, COALESCE(SUM(CASE WHEN exempt = 1 THEN quoted ELSE amount END), 0)"
                " AS credits FROM credit_holds WHERE status = 'captured' AND created_at >= ? GROUP BY 1, 2 ORDER BY 1, 2",
                (since,))]
            by_tier = [dict(r) for r in conn.execute(
                "SELECT p.name AS tier, COUNT(DISTINCT a.user_id) AS accounts, COALESCE(SUM(a.balance), 0) AS balance"
                " FROM credit_accounts a JOIN credit_plans p ON p.id = a.plan_id GROUP BY p.id ORDER BY p.system DESC, p.id")]
            top = [dict(r) for r in conn.execute(
                "SELECT user_id, COALESCE(SUM(amount), 0) AS credits, COUNT(*) AS n FROM credit_holds WHERE status = 'captured'"
                " AND exempt = 0 AND created_at >= ? GROUP BY user_id ORDER BY credits DESC LIMIT 5", (since,))]
            estimated = conn.execute("SELECT COALESCE(SUM(quoted_cost), 0), COUNT(*) FROM scan_metrics WHERE outcome = 'done'"
                                     " AND at >= ?", (since,)).fetchone()
            failed = conn.execute("SELECT COUNT(*) FROM scan_metrics WHERE outcome != 'done' AND at >= ?", (since,)).fetchone()[0]
        return {"real_ops": real[0], "real_credits": real[1], "refund_ops": refunds[0], "refund_credits": refunds[1],
                "exempt_ops": exempt[0], "exempt_credits": exempt[1], "by_op": by_op, "by_tier": by_tier, "top": top,
                "estimated": estimated[0], "estimated_runs": estimated[1], "failed_runs": failed}

    def history(self, *, user_id: int | None = None, kind: str = "", limit: int = 100) -> list[dict]:
        sql, args = "SELECT * FROM credit_ledger WHERE 1 = 1", []
        if user_id is not None:
            sql += " AND user_id = ?"
            args.append(user_id)
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        with self._read() as conn:
            return [dict(r) for r in conn.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, min(limit, 500)))]

    ledger = history

    def metrics_history(self, *, user_id: int, limit: int = 20) -> list[dict]:
        with self._read() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT at, kind, mode, modules, outcome, quoted_cost FROM scan_metrics WHERE user_id = ?"
                " ORDER BY id DESC LIMIT ?", (user_id, limit))]

    def compare_users(self) -> list[dict]:
        """Cuentas que han usado «Comparar» con sitios nuevos (para medir el impacto
        de restringirlo). Las comparaciones de sitios ya guardados no se registran."""
        with self._read() as conn:
            rows = conn.execute(
                "SELECT user_id, COUNT(*) AS n, MAX(at) AS last FROM scan_metrics WHERE kind = 'compare'"
                " GROUP BY user_id").fetchall()
            extra = conn.execute(
                "SELECT user_id, COUNT(*) AS n, MAX(at) AS last FROM audit_log WHERE event = 'analisis_iniciado'"
                " AND detail LIKE 'comparaci%' AND user_id IS NOT NULL GROUP BY user_id").fetchall() \
                if conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'audit_log'").fetchone() else []
        merged: dict[int, dict] = {}
        for r in [*rows, *extra]:
            m = merged.setdefault(r["user_id"], {"user_id": r["user_id"], "n": 0, "last": 0})
            m["n"] = max(m["n"], r["n"])
            m["last"] = max(m["last"], r["last"] or 0)
        return list(merged.values())

    # -- medición -------------------------------------------------------------

    def record_metric(self, *, user_id: int | None, kind: str, mode: str, modules: list[str], outcome: str,
                      seconds: float, requests: int, module_stats: dict, quoted_cost: int) -> None:
        """Consumo real de un análisis. No guarda el sitio analizado ni sus hallazgos."""
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO scan_metrics (at, user_id, kind, mode, modules, outcome, seconds, requests,"
                " module_stats, quoted_cost) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.clock(), user_id, kind[:20], mode[:20], ",".join(modules)[:300], outcome,
                 round(seconds, 3), int(requests), json.dumps(module_stats)[:4000], int(quoted_cost)),
            )

    def metrics_summary(self) -> list[dict]:
        stats: dict[str, dict] = {}
        with self._read() as conn:
            rows = conn.execute("SELECT module_stats FROM scan_metrics WHERE outcome = 'done'").fetchall()
        for row in rows:
            for name, s in json.loads(row[0] or "{}").items():
                agg = stats.setdefault(name, {"module": name, "runs": 0, "seconds": 0.0, "requests": 0})
                agg["runs"] += 1
                agg["seconds"] += float(s.get("seconds", 0))
                agg["requests"] += int(s.get("requests", 0))
        return [{"module": a["module"], "runs": a["runs"], "avg_seconds": round(a["seconds"] / a["runs"], 2),
                 "avg_requests": round(a["requests"] / a["runs"], 1)} for a in stats.values()]


def _valid_hhmm(value: str) -> bool:
    parts = value.split(":") if isinstance(value, str) else []
    return (len(parts) == 2 and all(p.isdigit() and len(p) == 2 for p in parts)
            and int(parts[0]) < 24 and int(parts[1]) < 60)
