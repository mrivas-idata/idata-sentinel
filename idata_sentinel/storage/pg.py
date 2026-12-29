"""Modo PostgreSQL / Supabase (opcional).

Si la variable de entorno ``IDATA_SENTINEL_DATABASE_URL`` tiene una cadena de
conexión de Postgres, las cuentas, los créditos, las verificaciones de dominio y
los análisis se guardan allí. Sin ella, todo sigue en SQLite como siempre.

Las tablas NO se crean desde el programa: se crean una vez ejecutando
``docs/supabase/esquema_supabase.sql`` en la base. Al arrancar solo se comprueba
que existan.

Esta capa imita lo justo de ``sqlite3`` para que el resto del código no cambie:
``?`` → ``%s``, ``INSERT OR IGNORE`` → ``ON CONFLICT DO NOTHING``, ``lastrowid``
mediante ``RETURNING id``, ``BEGIN IMMEDIATE`` → transacción con bloqueo
consultivo, filas accesibles por nombre y por posición, y errores de integridad
convertidos en ``sqlite3.IntegrityError``. La cadena de conexión (que contiene la
contraseña) nunca se escribe en registros ni en mensajes de error.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from decimal import Decimal
from functools import lru_cache

ENV_DATABASE_URL = "IDATA_SENTINEL_DATABASE_URL"

#: Tablas cuya clave es una columna `id` autogenerada (para emular `lastrowid`).
_IDENTITY_TABLES = frozenset({
    "users", "audit_log", "credit_plans", "credit_ledger", "credit_holds", "credit_tier_changes",
    "credit_user_overrides", "scan_metrics", "domain_verifications", "scans",
})
#: Tablas que deben existir para aceptar la base (creadas por esquema_supabase.sql).
_REQUIRED_TABLES = ("users", "sessions", "settings", "credit_plans", "credit_accounts", "credit_ledger",
                    "credit_holds", "domain_verifications", "scans", "monitors")
#: Número fijo del bloqueo que serializa las escrituras de saldo (equivale a BEGIN IMMEDIATE).
_WRITE_LOCK_KEY = 7426001
_POOL_MAX = 8


class SchemaMissing(RuntimeError):
    pass


def database_url() -> str | None:
    value = (os.environ.get(ENV_DATABASE_URL) or "").strip()
    return value or None


# -- traducción de SQL ---------------------------------------------------------

_INSERT_TABLE = re.compile(r"(?is)^\s*INSERT\s+(?:OR\s+(IGNORE|REPLACE)\s+)?INTO\s+([a-z_][a-z0-9_]*)")
_PRAGMA_TABLE_INFO = re.compile(r"(?is)^\s*PRAGMA\s+table_info\(\s*([a-z_][a-z0-9_]*)\s*\)\s*$")


@lru_cache(maxsize=1024)
def translate(sql: str) -> str:
    """SQL escrito para SQLite → SQL de Postgres (sin cambiar su significado)."""
    out = sql.replace("%", "%%").replace("?", "%s")
    out = out.replace("FROM sqlite_master WHERE name =", "FROM information_schema.tables"
                      " WHERE table_schema = current_schema() AND table_name =")
    m = _INSERT_TABLE.match(out)
    if not m:
        return out
    mode, table = (m.group(1) or "").upper(), m.group(2).lower()
    out = out[:m.start()] + f"INSERT INTO {table}" + out[m.end():]
    upper = out.upper()
    if mode == "IGNORE":
        out += " ON CONFLICT DO NOTHING"
    elif mode == "REPLACE":
        if table != "settings":  # único uso en el programa
            raise ValueError("INSERT OR REPLACE solo está soportado para settings")
        out += " ON CONFLICT (key) DO UPDATE SET value = excluded.value"
    if table in _IDENTITY_TABLES and " RETURNING " not in upper:
        out += " RETURNING id"
    return out


# -- filas y cursores ----------------------------------------------------------

def _plain(value):
    # SUM/AVG de Postgres devuelven Decimal; SQLite devuelve int/float.
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    return value


class Row(tuple):
    """Fila como sqlite3.Row: por posición, por nombre, keys() y dict(row)."""

    __slots__ = ()
    _names: tuple = ()

    def __new__(cls, names, values):
        obj = super().__new__(cls, (_plain(v) for v in values))
        return obj

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return tuple.__getitem__(self, self._index[key])
            except KeyError:
                raise IndexError(f"No item with that key: {key}") from None
        return tuple.__getitem__(self, key)

    def keys(self):
        return list(self._names)


@lru_cache(maxsize=512)
def _row_class(names: tuple) -> type:
    # Como sqlite3.Row: con nombres repetidos (p. ej. s.created_at y u.* con created_at)
    # gana la PRIMERA columna. Importa para la caducidad de sesiones.
    index: dict[str, int] = {}
    for i, n in enumerate(names):
        index.setdefault(n, i)
    return type("Row", (Row,), {"__slots__": (), "_names": names, "_index": index})


class Cursor:
    def __init__(self, rows: list, rowcount: int, lastrowid):
        self._rows = rows
        self._pos = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self):
        rows, self._pos = self._rows[self._pos:], len(self._rows)
        return rows

    def __iter__(self):
        return iter(self.fetchall())


_EMPTY = Cursor([], -1, None)


# -- conexión ------------------------------------------------------------------

_pool: dict[str, list] = {}
_pool_lock = threading.Lock()


def _raw_connect(url: str):
    import psycopg  # solo se necesita en modo Postgres
    with _pool_lock:
        bucket = _pool.get(url)
        while bucket:
            raw = bucket.pop()
            if not raw.closed:
                return raw
    try:
        return psycopg.connect(url, autocommit=True, prepare_threshold=None, connect_timeout=15)
    except psycopg.OperationalError:
        # Sin el detalle original: podría incluir el servidor o el usuario.
        raise sqlite3.OperationalError("No se pudo conectar con la base de datos PostgreSQL.") from None


def _release(url: str, raw) -> None:
    from psycopg.pq import TransactionStatus
    if raw.closed:
        return
    if raw.info.transaction_status != TransactionStatus.IDLE:
        try:
            raw.rollback()
        except Exception:  # noqa: BLE001
            raw.close()
            return
    with _pool_lock:
        bucket = _pool.setdefault(url, [])
        if len(bucket) < _POOL_MAX:
            bucket.append(raw)
            return
    raw.close()


class Connection:
    """Conexión con la forma de sqlite3.Connection.

    implicit_tx=True imita el modo por defecto de sqlite3 (abre transacción sola y
    ``with conn:`` confirma o deshace). implicit_tx=False imita
    ``isolation_level=None``: cada sentencia se confirma sola salvo entre
    ``BEGIN IMMEDIATE`` y ``COMMIT``/``ROLLBACK`` explícitos.
    """

    def __init__(self, url: str, *, implicit_tx: bool = True):
        self._url = url
        self._raw = _raw_connect(url)
        self._implicit = implicit_tx
        self._in_tx = False
        self.row_factory = None  # se acepta por compatibilidad; las filas siempre son Row

    # sqlite3: `with conn:` confirma o deshace, pero no cierra. Aquí además se
    # devuelve la conexión al grupo: el código nunca la reutiliza después.
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if self._in_tx and self._raw is not None:
                self._raw.execute("COMMIT" if exc_type is None else "ROLLBACK")
                self._in_tx = False
        finally:
            self.close()
        return False

    def close(self) -> None:
        if self._raw is None:
            return
        raw, self._raw = self._raw, None
        if self._in_tx:
            try:
                raw.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                raw.close()
        self._in_tx = False
        _release(self._url, raw)

    def commit(self) -> None:
        if self._in_tx:
            self._raw.execute("COMMIT")
            self._in_tx = False

    def rollback(self) -> None:
        if self._in_tx:
            self._raw.execute("ROLLBACK")
            self._in_tx = False

    def executescript(self, script: str) -> None:
        """El esquema lo crea esquema_supabase.sql; aquí no se ejecuta DDL de SQLite."""
        return None

    def executemany(self, sql: str, seq) -> Cursor:
        total = 0
        for params in seq:
            cur = self.execute(sql, params)
            total += max(cur.rowcount, 0)
        return Cursor([], total, None)

    def execute(self, sql: str, params=()) -> Cursor:
        import psycopg
        if self._raw is None:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        head = sql.lstrip()[:20].upper()
        if head.startswith("PRAGMA"):
            m = _PRAGMA_TABLE_INFO.match(sql)
            if not m:
                return _EMPTY
            sql, params = ("SELECT column_name AS name FROM information_schema.columns"
                           " WHERE table_schema = current_schema() AND table_name = ?"), (m.group(1).lower(),)
        elif head.startswith("BEGIN"):
            self._raw.execute("BEGIN")
            self._in_tx = True
            self._raw.execute("SELECT pg_advisory_xact_lock(%s)", (_WRITE_LOCK_KEY,))
            return _EMPTY
        elif head.startswith(("COMMIT", "END")):
            self.commit()
            return _EMPTY
        elif head.startswith("ROLLBACK"):
            self.rollback()
            return _EMPTY
        if self._implicit and not self._in_tx:
            self._raw.execute("BEGIN")
            self._in_tx = True
        query = translate(sql)
        try:
            cur = self._raw.execute(query, list(params) if params is not None else [])
        except psycopg.IntegrityError as exc:
            # Mensaje sin valores de las filas (podrían ser datos personales).
            name = getattr(getattr(exc, "diag", None), "constraint_name", None) or "restricción"
            raise sqlite3.IntegrityError(f"Violación de integridad ({name})") from None
        except psycopg.errors.UndefinedTable as exc:
            detail = getattr(getattr(exc, "diag", None), "message_primary", "") or ""
            raise SchemaMissing(f"{_SCHEMA_HELP} ({detail})") from None
        rows: list = []
        lastrowid = None
        if cur.description is not None:
            cls = _row_class(tuple(d.name for d in cur.description))
            rows = [cls(None, values) for values in cur.fetchall()]
            if query.endswith(" RETURNING id") and rows and len(rows[0]) == 1:
                lastrowid = rows[0][0]
                rows = []
        return Cursor(rows, cur.rowcount, lastrowid)


def connect(url: str, *, implicit_tx: bool = True) -> Connection:
    return Connection(url, implicit_tx=implicit_tx)


_SCHEMA_HELP = ("La base PostgreSQL no tiene las tablas de IDATA Sentinel. Ejecuta una vez "
                "docs/supabase/esquema_supabase.sql en la base (en Supabase: SQL Editor) y vuelve a iniciar.")

_checked: set[str] = set()


def check_schema(url: str) -> None:
    """Comprueba (sin escribir nada) que la base tenga el esquema esperado."""
    if url in _checked:
        return
    conn = connect(url, implicit_tx=False)
    try:
        found = {r["table_name"] for r in conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()")}
        missing = [t for t in _REQUIRED_TABLES if t not in found]
        if missing:
            raise SchemaMissing(_SCHEMA_HELP)
        row = conn.execute("SELECT value FROM settings WHERE key = 'credits_schema'").fetchone()
        if row is None or int(row["value"]) < 2:
            raise SchemaMissing(_SCHEMA_HELP)
    finally:
        conn.close()
    _checked.add(url)
