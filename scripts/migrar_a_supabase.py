"""Copia los datos de IDATA Sentinel desde SQLite a PostgreSQL/Supabase.

Uso (desde la carpeta del proyecto, con IDATA_SENTINEL_DATABASE_URL definida):

    python scripts/migrar_a_supabase.py              # solo revisa: no escribe nada
    python scripts/migrar_a_supabase.py --ejecutar   # respalda, copia y verifica

Reglas de seguridad:
* Antes de copiar, respalda los archivos SQLite en «respaldo-antes-supabase-<fecha>».
  Los archivos originales no se modifican ni se borran.
* Solo copia a una base sin cuentas: si Supabase ya tiene usuarios, se detiene.
* Todo se copia en UNA transacción: si algo falla, Supabase queda como estaba.
* No se copian sesiones ni enlaces de contraseña (hay que volver a iniciar sesión).
* Los hallazgos cifrados se copian tal cual: la clave de cifrado no viaja a la base.
* Nunca imprime la cadena de conexión ni datos de las cuentas, solo conteos.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from idata_sentinel.storage.accounts import MAIN_STORE, accounts_path_for, user_store_path  # noqa: E402
from idata_sentinel.storage.db import DEFAULT_DB_PATH  # noqa: E402
from idata_sentinel.storage.pg import ENV_DATABASE_URL  # noqa: E402

#: Tablas de la base de cuentas, en orden de dependencias. Las de créditos se
#: reemplazan enteras (los niveles y costos del esquema son solo valores iniciales).
ACCOUNT_TABLES = ("users", "settings", "credit_costs", "credit_plans", "credit_plan_features", "credit_role_plans",
                  "credit_accounts", "credit_ledger", "credit_holds", "credit_tier_changes", "credit_user_overrides",
                  "scan_metrics", "domain_verifications", "audit_log", "attempts")
REPLACED_SEEDS = ("credit_role_plans", "credit_plan_features", "credit_plans", "credit_costs", "settings")
SKIPPED = ("sessions", "reset_tokens")
IDENTITY = ("users", "audit_log", "credit_plans", "credit_ledger", "credit_holds", "credit_tier_changes",
            "credit_user_overrides", "scan_metrics", "domain_verifications", "scans")


def sqlite_rows(path: Path, table: str) -> tuple[list[str], list[tuple]]:
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
            return [], []
        cur = conn.execute(f"SELECT * FROM {table}")
        return [d[0] for d in cur.description], cur.fetchall()


def pg_columns(conn, table: str) -> list[str]:
    return [r[0] for r in conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema()"
        " AND table_name = %s ORDER BY ordinal_position", (table,))]


def insert(conn, table: str, cols: list[str], rows: list[tuple], *, returning: bool = False) -> list:
    if not rows:
        return []
    sql = (f"INSERT INTO {table} ({', '.join(cols)}) OVERRIDING SYSTEM VALUE VALUES ({', '.join(['%s'] * len(cols))})"
           if "id" in cols and table in IDENTITY else
           f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})")
    if returning:
        sql += " RETURNING id"
        return [conn.execute(sql, row).fetchone()[0] for row in rows]
    with conn.cursor() as cur:
        cur.executemany(sql, rows)
    return []


def scan_sources(accounts_db: Path, main_db: Path) -> list[tuple[int, Path]]:
    """(id de cuenta, archivo de análisis) de cada cuenta con datos."""
    out = []
    with sqlite3.connect(f"file:{accounts_db}?mode=ro", uri=True) as conn:
        for uid, db_file in conn.execute("SELECT id, db_file FROM users ORDER BY id"):
            path = main_db if db_file == MAIN_STORE else (user_store_path(main_db, db_file) if db_file else None)
            if path is not None and Path(path).exists():
                out.append((uid, Path(path)))
    return out


def summary_local(accounts_db: Path, sources) -> dict:
    counts = {t: len(sqlite_rows(accounts_db, t)[1]) for t in ACCOUNT_TABLES}
    counts["scans"] = sum(len(sqlite_rows(p, "scans")[1]) for _, p in sources)
    counts["monitors"] = sum(len(sqlite_rows(p, "monitors")[1]) for _, p in sources)
    counts["archived_targets"] = sum(len(sqlite_rows(p, "archived_targets")[1]) for _, p in sources)
    counts["priority_profiles"] = sum(len(sqlite_rows(p, "priority_profiles")[1]) for _, p in sources)
    counts["scan_priorities"] = sum(len(sqlite_rows(p, "scan_priorities")[1]) for _, p in sources)
    return counts


def balances_local(accounts_db: Path) -> dict:
    with sqlite3.connect(f"file:{accounts_db}?mode=ro", uri=True) as conn:
        return {u: (b, s) for u, b, s in conn.execute(
            "SELECT a.user_id, a.balance, (SELECT COALESCE(SUM(delta), 0) FROM credit_ledger l WHERE l.user_id = a.user_id)"
            " FROM credit_accounts a")}


def migrate(conn, accounts_db: Path, sources) -> None:
    # 1) Base de cuentas y créditos (los ids se conservan).
    for table in REPLACED_SEEDS:
        conn.execute(f"DELETE FROM {table}")
    for table in ACCOUNT_TABLES:
        cols, rows = sqlite_rows(accounts_db, table)
        target = set(pg_columns(conn, table))
        keep = [i for i, c in enumerate(cols) if c in target]
        dropped = [c for c in cols if c not in target]
        if dropped:
            print(f"  aviso: {table}: columnas antiguas no copiadas: {', '.join(dropped)}")
        insert(conn, table, [cols[i] for i in keep], [tuple(r[i] for i in keep) for r in rows])
    # 2) Análisis de cada cuenta: los ids de SQLite se repiten entre archivos, así que
    #    se asignan ids nuevos y scan_priorities se traduce con ese mapa.
    for uid, path in sources:
        cols, rows = sqlite_rows(path, "scans")
        data_cols = [c for c in cols if c != "id"]
        new_ids = insert(conn, "scans", ["user_id", *data_cols],
                         [(uid, *[r[cols.index(c)] for c in data_cols]) for r in rows], returning=True)
        id_map = {r[cols.index("id")]: new for r, new in zip(rows, new_ids)}
        for table in ("monitors", "archived_targets", "priority_profiles"):
            tcols, trows = sqlite_rows(path, table)
            target = set(pg_columns(conn, table))
            keep = [i for i, c in enumerate(tcols) if c in target]
            insert(conn, table, ["user_id", *[tcols[i] for i in keep]], [(uid, *[r[i] for i in keep]) for r in trows])
        pcols, prows = sqlite_rows(path, "scan_priorities")
        mapped = [(id_map[r[0]], *r[1:]) for r in prows if r[0] in id_map]
        insert(conn, "scan_priorities", pcols, mapped)
    # 3) Contadores de ids: que los nuevos registros sigan después de los copiados.
    for table in IDENTITY:
        conn.execute(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'),"
                     f" GREATEST((SELECT COALESCE(MAX(id), 0) FROM {table}), 1), (SELECT COUNT(*) > 0 FROM {table}))")


def summary_pg(conn) -> dict:
    tables = (*ACCOUNT_TABLES, "scans", "monitors", "archived_targets", "priority_profiles", "scan_priorities")
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}


def balances_pg(conn) -> dict:
    return {u: (b, int(s)) for u, b, s in conn.execute(
        "SELECT a.user_id, a.balance, (SELECT COALESCE(SUM(delta), 0) FROM credit_ledger l WHERE l.user_id = a.user_id)"
        " FROM credit_accounts a")}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ejecutar", action="store_true", help="respaldar, copiar y verificar (sin esto solo revisa)")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="base principal SQLite (idata_sentinel.db)")
    args = parser.parse_args(argv)

    url = (os.environ.get(ENV_DATABASE_URL) or "").strip()
    if not url:
        print(f"Falta la variable {ENV_DATABASE_URL}. Ejecuta primero configurar_supabase.bat.")
        return 2
    main_db = Path(args.db).resolve()
    accounts_db = accounts_path_for(main_db)
    if not accounts_db.exists():
        print("No se encontró la base de cuentas SQLite junto a la base principal.")
        return 2
    sources = scan_sources(accounts_db, main_db)
    local = summary_local(accounts_db, sources)

    import psycopg
    try:
        conn = psycopg.connect(url, connect_timeout=20, prepare_threshold=None)
    except psycopg.OperationalError:
        print("No se pudo conectar con Supabase. Revisa la cadena (y la contraseña) con configurar_supabase.bat.")
        return 3
    with conn:
        missing = [t for t in (*ACCOUNT_TABLES, "scans") if not pg_columns(conn, t)]
        if missing:
            print("Supabase no tiene las tablas. Ejecuta docs/supabase/esquema_supabase.sql en el SQL Editor.")
            return 4
        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        print("Datos locales a copiar:", ", ".join(f"{k}={v}" for k, v in local.items() if v))
        print(f"Cuentas ya existentes en Supabase: {existing_users}")
        if existing_users:
            print("Supabase ya tiene cuentas: no se copia nada para no mezclar datos.")
            return 5
        if not args.ejecutar:
            print("Revisión terminada. Nada se escribió. Para copiar: --ejecutar")
            return 0

        backup = ROOT / f"respaldo-antes-supabase-{time.strftime('%Y%m%d-%H%M%S')}"
        backup.mkdir()
        for p in {accounts_db, main_db, *(p for _, p in sources)}:
            rel = p.relative_to(main_db.parent) if p.is_relative_to(main_db.parent) else Path(p.name)
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, backup / rel)
        print(f"Respaldo listo: {backup.name}")

        try:
            with conn.transaction():
                migrate(conn, accounts_db, sources)
                remote = summary_pg(conn)
                bad = [t for t, n in local.items() if remote.get(t) != n]
                if bad:
                    raise RuntimeError("los conteos no coinciden en: " + ", ".join(bad))
                if balances_pg(conn) != balances_local(accounts_db):
                    raise RuntimeError("los saldos o el historial de créditos no coinciden")
        except Exception as exc:  # noqa: BLE001
            print(f"Migración CANCELADA, Supabase quedó como estaba: {exc}")
            return 6
    print("Migración completa y verificada: conteos, saldos e historial coinciden.")
    print("Las sesiones no se copian: hay que volver a iniciar sesión.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
