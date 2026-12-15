"""Persistencia de escaneos y monitores (plan maestro §2, §6).

SQLite para el MVP local; el esquema es deliberadamente plano (JSON en columnas
de texto) para poder migrar a PostgreSQL/Supabase sin reescribir consultas
complejas (§11.3).

Todas las marcas de tiempo se reciben como parámetro en vez de leerse del reloj
interno: eso hace los tests deterministas y permite reconstruir históricos.
"""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from idata_sentinel.storage.crypto import ENV_KEY, Cipher, DecryptionError, cipher_from_env

#: En un contenedor redeployable el sistema de archivos es efímero: si la base
#: queda dentro de la imagen, cada despliegue borra la línea base de todos los
#: clientes y el monitoreo pierde su referencia. `IDATA_SENTINEL_DB` debe
#: apuntar a un volumen persistente (p. ej. /data/sentinel.db en Railway).
ENV_DB_PATH = "IDATA_SENTINEL_DB"
DEFAULT_DB_PATH = Path(os.environ.get(ENV_DB_PATH) or "idata_sentinel.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT    NOT NULL,
    mode        TEXT    NOT NULL,
    scanned_at  TEXT    NOT NULL,
    score       INTEGER NOT NULL,
    grade       TEXT    NOT NULL,
    findings    TEXT    NOT NULL,
    artifacts   TEXT    NOT NULL,
    is_baseline INTEGER NOT NULL DEFAULT 0,
    encrypted   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target, scanned_at);

CREATE TABLE IF NOT EXISTS monitors (
    target       TEXT PRIMARY KEY,
    schedule     TEXT NOT NULL,
    mode         TEXT NOT NULL DEFAULT 'passive',
    webhook_url  TEXT,
    created_at   TEXT NOT NULL,
    last_run_at  TEXT,
    active       INTEGER NOT NULL DEFAULT 1,
    modules      TEXT NOT NULL DEFAULT 'all',
    notify_email TEXT
);

-- Objetivos ocultos de la interfaz. Un objetivo no tiene tabla propia (es el
-- valor `target` de sus escaneos), así que "eliminarlo" borrando filas de
-- `scans` destruiría el historial. Archivar solo registra la marca: escaneos,
-- hallazgos, evidencias y línea base quedan intactos y se puede restaurar.
CREATE TABLE IF NOT EXISTS archived_targets (
    target      TEXT PRIMARY KEY,
    archived_at TEXT NOT NULL
);

-- Prioridades personalizadas (scoring/custom_score.py). La app no tiene cuentas
-- de usuario: el perfil es de la instalación. `name` permite más perfiles a futuro.
CREATE TABLE IF NOT EXISTS priority_profiles (
    name        TEXT PRIMARY KEY,
    priorities  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

-- Prioridades vigentes cuando se guardó cada análisis. Se escribe una sola vez
-- (INSERT OR IGNORE): cambiar el perfil después no altera el registro histórico.
CREATE TABLE IF NOT EXISTS scan_priorities (
    scan_id     INTEGER PRIMARY KEY REFERENCES scans(id),
    profile     TEXT NOT NULL,
    priorities  TEXT NOT NULL,
    saved_at    TEXT NOT NULL
);
"""

DEFAULT_PROFILE = "predeterminado"

#: Columnas añadidas después de la primera versión del esquema. SQLite no tiene
#: "ADD COLUMN IF NOT EXISTS", así que se comprueba antes de aplicar.
_MIGRATIONS = (
    ("monitors", "modules", "TEXT NOT NULL DEFAULT 'all'"),
    ("scans", "encrypted", "INTEGER NOT NULL DEFAULT 0"),
    ("monitors", "notify_email", "TEXT"),
)

SCHEDULES = {"daily": 1, "weekly": 7, "monthly": 30}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class ScanRecord:
    id: int
    target: str
    mode: str
    scanned_at: str
    score: int
    grade: str
    findings: list[dict]
    artifacts: dict
    is_baseline: bool
    encrypted: bool = False

    def surface_map(self) -> dict | None:
        return self.artifacts.get("asset_inventory", {}).get("surface_map")


@dataclass(frozen=True)
class MonitorRecord:
    target: str
    schedule: str
    mode: str
    webhook_url: str | None
    created_at: str
    last_run_at: str | None
    active: bool
    modules: str = "all"
    notify_email: str | None = None

    def is_due(self, *, now: str) -> bool:
        if not self.active:
            return False
        if self.last_run_at is None:
            return True
        interval = timedelta(days=SCHEDULES.get(self.schedule, 7))
        return datetime.fromisoformat(now) - datetime.fromisoformat(self.last_run_at) >= interval


class ScanStore:
    """Acceso a la base. Abre y cierra la conexión por operación: los escaneos
    son esporádicos y así no hay estado compartido entre hilos del worker."""

    def __init__(self, path: Path | str = DEFAULT_DB_PATH, *, cipher: Cipher | None = None) -> None:
        self.path = Path(path)
        #: Sin clave configurada el cifrado queda inactivo y cada fila registra
        #: en qué modo se escribió (plan maestro §1.4).
        self.cipher = cipher if cipher is not None else cipher_from_env()
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            for table, column, definition in _MIGRATIONS:
                existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
                if column not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    # -- escaneos ----------------------------------------------------------

    def record_scan(
        self,
        *,
        target: str,
        mode: str,
        score: int,
        grade: str,
        findings: list[dict],
        artifacts: dict | None = None,
        scanned_at: str | None = None,
    ) -> ScanRecord:
        """El primer escaneo de un objetivo queda automáticamente como baseline (§6)."""
        scanned_at = scanned_at or utcnow()
        is_baseline = self.baseline(target) is None

        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (target, mode, scanned_at, score, grade, findings, artifacts,"
                " is_baseline, encrypted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    target, mode, scanned_at, score, grade,
                    self.cipher.encrypt(json.dumps(findings, ensure_ascii=False)),
                    self.cipher.encrypt(json.dumps(artifacts or {}, ensure_ascii=False)),
                    int(is_baseline),
                    int(self.cipher.enabled),
                ),
            )
            scan_id = cursor.lastrowid

        return ScanRecord(
            id=scan_id, target=target, mode=mode, scanned_at=scanned_at, score=score,
            grade=grade, findings=findings, artifacts=artifacts or {}, is_baseline=is_baseline,
        )

    def _row_to_scan(self, row: sqlite3.Row) -> ScanRecord:
        # La fila dice cómo se escribió: una base creada antes de activar el
        # cifrado se sigue leyendo sin tocarla.
        was_encrypted = "encrypted" in row.keys() and bool(row["encrypted"])
        if was_encrypted and not self.cipher.enabled:
            raise DecryptionError(
                f"El escaneo {row['id']} está cifrado y no hay clave configurada. "
                f"Define {ENV_KEY} para poder leerlo."
            )
        decode = self.cipher.decrypt if was_encrypted else (lambda value: value)

        return ScanRecord(
            id=row["id"], target=row["target"], mode=row["mode"], scanned_at=row["scanned_at"],
            score=row["score"], grade=row["grade"],
            findings=json.loads(decode(row["findings"])),
            artifacts=json.loads(decode(row["artifacts"])),
            is_baseline=bool(row["is_baseline"]),
            encrypted=was_encrypted,
        )

    def baseline(self, target: str) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE target = ? AND is_baseline = 1 ORDER BY id DESC LIMIT 1",
                (target,),
            ).fetchone()
        return self._row_to_scan(row) if row else None

    def latest_scan(self, target: str, *, before_id: int | None = None) -> ScanRecord | None:
        query = "SELECT * FROM scans WHERE target = ?"
        params: list = [target]
        if before_id is not None:
            query += " AND id < ?"
            params.append(before_id)
        query += " ORDER BY id DESC LIMIT 1"

        with self._connect() as conn:
            row = conn.execute(query, params).fetchone()
        return self._row_to_scan(row) if row else None

    def set_baseline(self, target: str, scan_id: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE scans SET is_baseline = 0 WHERE target = ?", (target,))
            conn.execute("UPDATE scans SET is_baseline = 1 WHERE id = ? AND target = ?", (scan_id, target))

    def history(self, target: str, *, limit: int = 30) -> list[ScanRecord]:
        """Orden cronológico ascendente: así se grafica la tendencia directamente."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?", (target, limit)
            ).fetchall()
        return [self._row_to_scan(r) for r in reversed(rows)]

    def get_scan(self, scan_id: int) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_scan(row) if row else None

    def versions(self, target: str) -> list[dict]:
        """Versiones (análisis guardados) de un objetivo, de la más antigua a la más
        reciente, sin descifrar hallazgos: la versión n.º k es la k-ésima de la lista."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, mode, scanned_at, score, grade, is_baseline FROM scans"
                " WHERE target = ? ORDER BY id ASC", (target,)
            ).fetchall()
        return [
            {"id": r["id"], "number": n, "mode": r["mode"], "scanned_at": r["scanned_at"],
             "score": r["score"], "grade": r["grade"], "is_baseline": bool(r["is_baseline"])}
            for n, r in enumerate(rows, start=1)
        ]

    # -- prioridades personalizadas -----------------------------------------

    def get_priorities(self, name: str = DEFAULT_PROFILE) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT priorities, updated_at FROM priority_profiles WHERE name = ?", (name,)
            ).fetchone()
        if row is None:
            return None
        return {"priorities": json.loads(row["priorities"]), "updated_at": row["updated_at"], "name": name}

    def save_priorities(self, priorities: dict, *, name: str = DEFAULT_PROFILE, at: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO priority_profiles (name, priorities, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(name) DO UPDATE SET priorities = excluded.priorities,"
                " updated_at = excluded.updated_at",
                (name, json.dumps(priorities, ensure_ascii=False, sort_keys=True), at or utcnow()),
            )

    def record_scan_priorities(
        self, scan_id: int, priorities: dict, *, profile: str = DEFAULT_PROFILE, at: str | None = None
    ) -> bool:
        """Foto de las prioridades usadas por un análisis. Nunca sobrescribe."""
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO scan_priorities (scan_id, profile, priorities, saved_at)"
                " VALUES (?, ?, ?, ?)",
                (scan_id, profile, json.dumps(priorities, ensure_ascii=False, sort_keys=True), at or utcnow()),
            )
        return cursor.rowcount > 0

    def scan_priorities(self, scan_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT profile, priorities, saved_at FROM scan_priorities WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if row is None:
            return None
        return {"profile": row["profile"], "priorities": json.loads(row["priorities"]), "saved_at": row["saved_at"]}

    def targets(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT DISTINCT target FROM scans ORDER BY target").fetchall()
        return [r["target"] for r in rows]

    # -- objetivos archivados ---------------------------------------------

    def active_targets(self) -> list[str]:
        """Objetivos con escaneos que no están archivados (lo que muestra la interfaz)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT target FROM scans"
                " WHERE target NOT IN (SELECT target FROM archived_targets) ORDER BY target"
            ).fetchall()
        return [r["target"] for r in rows]

    def has_scans(self, target: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM scans WHERE target = ? LIMIT 1", (target,)).fetchone()
        return row is not None

    def archive_target(self, target: str, *, at: str | None = None) -> bool:
        """Oculta el objetivo sin tocar sus escaneos. Idempotente: devuelve False si ya estaba archivado."""
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO archived_targets (target, archived_at) VALUES (?, ?)",
                (target, at or utcnow()),
            )
        return cursor.rowcount > 0

    def restore_target(self, target: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM archived_targets WHERE target = ?", (target,))
        return cursor.rowcount > 0

    def is_archived(self, target: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM archived_targets WHERE target = ?", (target,)).fetchone()
        return row is not None

    def archived_targets(self) -> list[tuple[str, str]]:
        """(objetivo, fecha de archivo), el más reciente primero."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT target, archived_at FROM archived_targets ORDER BY archived_at DESC"
            ).fetchall()
        return [(r["target"], r["archived_at"]) for r in rows]

    # -- monitores ---------------------------------------------------------

    def add_monitor(
        self,
        *,
        target: str,
        schedule: str = "weekly",
        mode: str = "passive",
        webhook_url: str | None = None,
        created_at: str | None = None,
        modules: str = "all",
        notify_email: str | None = None,
    ) -> MonitorRecord:
        if schedule not in SCHEDULES:
            raise ValueError(f"Cadencia inválida: {schedule!r}. Usa una de {sorted(SCHEDULES)}.")
        created_at = created_at or utcnow()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO monitors (target, schedule, mode, webhook_url, created_at, active,"
                " modules, notify_email) VALUES (?, ?, ?, ?, ?, 1, ?, ?)"
                " ON CONFLICT(target) DO UPDATE SET schedule = excluded.schedule,"
                " mode = excluded.mode, webhook_url = excluded.webhook_url,"
                " modules = excluded.modules, notify_email = excluded.notify_email, active = 1",
                (target, schedule, mode, webhook_url, created_at, modules, notify_email),
            )
        return self.get_monitor(target)  # type: ignore[return-value]

    def _row_to_monitor(self, row: sqlite3.Row) -> MonitorRecord:
        keys = row.keys()
        return MonitorRecord(
            target=row["target"], schedule=row["schedule"], mode=row["mode"],
            webhook_url=row["webhook_url"], created_at=row["created_at"],
            last_run_at=row["last_run_at"], active=bool(row["active"]),
            modules=row["modules"] if "modules" in keys else "all",
            notify_email=row["notify_email"] if "notify_email" in keys else None,
        )

    def get_monitor(self, target: str) -> MonitorRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM monitors WHERE target = ?", (target,)).fetchone()
        return self._row_to_monitor(row) if row else None

    def list_monitors(self, *, only_active: bool = False) -> list[MonitorRecord]:
        query = "SELECT * FROM monitors"
        if only_active:
            query += " WHERE active = 1"
        query += " ORDER BY target"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_monitor(r) for r in rows]

    def remove_monitor(self, target: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM monitors WHERE target = ?", (target,))
        return cursor.rowcount > 0

    def mark_monitor_run(self, target: str, *, at: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE monitors SET last_run_at = ? WHERE target = ?", (at or utcnow(), target))

    def due_monitors(self, *, now: str | None = None) -> list[MonitorRecord]:
        now = now or utcnow()
        return [m for m in self.list_monitors(only_active=True) if m.is_due(now=now)]
