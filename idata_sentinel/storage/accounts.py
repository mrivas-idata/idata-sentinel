"""Cuentas de usuario, sesiones y registro de seguridad de la plataforma web.

Diseño de aislamiento
---------------------
Cada cuenta tiene **su propio archivo de base de datos** con el esquema de
siempre (`ScanStore`). Ninguna consulta de una cuenta puede devolver filas de
otra, porque las filas de otra cuenta no están en el archivo que se consulta.
El archivo se elige en el servidor a partir de la sesión, nunca a partir de
un dato que envíe el navegador.

* La primera cuenta administradora usa la base existente (``__principal__``):
  así los análisis anteriores quedan asignados a ella sin mover ni borrar filas.
* Las demás cuentas usan ``usuarios/u<id>.db`` junto a la base principal.

Este archivo (``<base>.cuentas.db``) guarda solo cuentas, sesiones, intentos y
el registro de eventos. Las contraseñas se guardan con scrypt (sal aleatoria
por cuenta) y los tokens de sesión y de restablecimiento solo como SHA-256: una
copia filtrada de esta base no permite iniciar sesión.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from idata_sentinel.storage import pg

MAIN_STORE = "__principal__"
_USER_DB_RE = re.compile(r"^u[0-9]{1,12}\.db$")

#: scrypt: N=2^15, r=8, p=1 → ~32 MiB por cálculo. Los parámetros se guardan
#: con cada hash para poder endurecerlos después sin invalidar cuentas.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 128 * 1024 * 1024

PASSWORD_MIN = 12
PASSWORD_MAX = 256
EMAIL_MAX = 254
NAME_MAX = 80

SESSION_IDLE_SECONDS = 2 * 3600       # sin actividad durante 2 h → hay que volver a entrar
SESSION_ABSOLUTE_SECONDS = 12 * 3600  # ninguna sesión dura más de 12 h
RESET_TOKEN_SECONDS = 3600            # enlace de restablecimiento: 1 h, un solo uso

#: Bloqueo por cuenta: tras 5 fallos seguidos, 15 min (y se duplica si sigue).
LOCK_AFTER_FAILURES = 5
LOCK_SECONDS = 15 * 60

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

#: Contraseñas que aparecen primero en cualquier diccionario de ataque.
_COMMON_PASSWORDS = frozenset({
    "123456789012", "password1234", "contraseña123", "contrasena123", "qwertyuiop12",
    "administrador", "adminadmin123", "idatasentinel", "1234567890ab", "abcdefghijkl",
    "passwordpassword", "123456123456", "111111111111", "000000000000", "qwerty123456",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    db_file TEXT UNIQUE,
    created_at REAL NOT NULL,
    last_login_at REAL,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS attempts (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts ON attempts(kind, key, at);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    user_id INTEGER,
    event TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
"""


# -- contraseñas --------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
                            p=_SCRYPT_P, maxmem=_SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=int(n),
                                r=int(r), p=int(p), maxmem=_SCRYPT_MAXMEM, dklen=len(digest_hex) // 2)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


#: Hash de relleno: si el correo no existe se verifica contra este, para que el
#: tiempo de respuesta no revele qué correos tienen cuenta.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(24))


def password_problem(password: str, *, email: str = "") -> str | None:
    """Motivo por el que una contraseña nueva no sirve, o None."""
    if len(password) < PASSWORD_MIN:
        return f"La contraseña debe tener al menos {PASSWORD_MIN} caracteres."
    if len(password) > PASSWORD_MAX:
        return f"La contraseña no puede superar {PASSWORD_MAX} caracteres."
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or len(set(password)) < 4:
        return "Esa contraseña es demasiado común o repetitiva. Elige otra."
    if email and lowered == email.lower():
        return "La contraseña no puede ser igual al correo."
    return None


def normalize_email(email: str) -> str | None:
    email = (email or "").strip().lower()
    if not email or len(email) > EMAIL_MAX or not _EMAIL_RE.match(email):
        return None
    return email


def mask_email(email: str) -> str:
    """'persona@dominio.cl' -> 'p***@dominio.cl' (para registros)."""
    local, _, domain = (email or "").partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class User:
    id: int
    email: str
    name: str
    role: str
    status: str
    db_file: str | None
    created_at: float
    last_login_at: float | None

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_active(self) -> bool:
        return self.status == "active"


@dataclass(frozen=True)
class Session:
    user: User
    csrf_token: str
    created_at: float


class AccountError(Exception):
    """Error de validación con un mensaje seguro de mostrar."""


class AccountStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        #: Con IDATA_SENTINEL_DATABASE_URL, las cuentas viven en PostgreSQL (Supabase).
        self._pg = pg.database_url()
        if self._pg:
            pg.check_schema(self._pg)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
        restrict_permissions(self.path)

    def _connect(self) -> sqlite3.Connection:
        if self._pg:
            return pg.connect(self._pg)  # type: ignore[return-value]
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # -- usuarios -------------------------------------------------------------

    @staticmethod
    def _user(row: sqlite3.Row | None) -> User | None:
        if row is None:
            return None
        return User(id=row["id"], email=row["email"], name=row["name"], role=row["role"],
                    status=row["status"], db_file=row["db_file"], created_at=row["created_at"],
                    last_login_at=row["last_login_at"])

    def count_users(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def get_user(self, user_id: int) -> User | None:
        with self._connect() as conn:
            return self._user(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())

    def get_user_by_email(self, email: str) -> User | None:
        normalized = normalize_email(email)
        if normalized is None:
            return None
        with self._connect() as conn:
            return self._user(conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone())

    def list_users(self) -> list[User]:
        with self._connect() as conn:
            return [self._user(r) for r in conn.execute("SELECT * FROM users ORDER BY id")]

    def main_store_owner(self) -> User | None:
        with self._connect() as conn:
            return self._user(conn.execute("SELECT * FROM users WHERE db_file = ?", (MAIN_STORE,)).fetchone())

    def create_user(self, *, email: str, password: str, name: str = "", role: str = "user",
                    status: str = "pending", main_store: bool = False) -> User:
        normalized = normalize_email(email)
        if normalized is None:
            raise AccountError("Escribe un correo electrónico válido.")
        name = (name or "").strip()[:NAME_MAX]
        problem = password_problem(password, email=normalized)
        if problem:
            raise AccountError(problem)
        if role not in ("user", "admin") or status not in ("pending", "active", "disabled"):
            raise ValueError("rol o estado inválido")
        password_hash = hash_password(password)
        with self._connect() as conn:
            try:
                cur = conn.execute(
                    "INSERT INTO users (email, name, password_hash, role, status, created_at, db_file)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (normalized, name, password_hash, role, status, time.time(),
                     MAIN_STORE if main_store else None),
                )
            except sqlite3.IntegrityError as exc:
                raise AccountError("No se pudo crear la cuenta con esos datos.") from exc
            user_id = cur.lastrowid
            if not main_store:
                # El nombre del archivo lo decide el servidor a partir del id numérico.
                conn.execute("UPDATE users SET db_file = ? WHERE id = ?", (f"u{user_id}.db", user_id))
        return self.get_user(user_id)

    def set_status(self, user_id: int, status: str) -> None:
        if status not in ("pending", "active", "disabled"):
            raise ValueError("estado inválido")
        with self._connect() as conn:
            conn.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))
            if status != "active":
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def set_role(self, user_id: int, role: str) -> None:
        """Cambia el rol y cierra las sesiones abiertas: los permisos nuevos rigen al volver a entrar."""
        if role not in ("user", "admin"):
            raise ValueError("rol inválido")
        with self._connect() as conn:
            conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def count_pending(self) -> int:
        """Cuentas registradas que esperan aprobación de la administración."""
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM users WHERE status = 'pending'").fetchone()[0]

    def admin_emails(self) -> list[str]:
        """Correos de las cuentas administradoras activas (destino de los avisos)."""
        with self._connect() as conn:
            return [r["email"] for r in conn.execute(
                "SELECT email FROM users WHERE role = 'admin' AND status = 'active' ORDER BY id")]

    def count_admins(self, *, only_active: bool = True) -> int:
        sql = "SELECT COUNT(*) FROM users WHERE role = 'admin'" + (" AND status = 'active'" if only_active else "")
        with self._connect() as conn:
            return conn.execute(sql).fetchone()[0]

    def set_password(self, user_id: int, password: str) -> None:
        user = self.get_user(user_id)
        if user is None:
            raise AccountError("La cuenta no existe.")
        problem = password_problem(password, email=user.email)
        if problem:
            raise AccountError(problem)
        with self._connect() as conn:
            conn.execute("UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = 0 WHERE id = ?",
                         (hash_password(password), user_id))
            # Cambiar la contraseña cierra todas las sesiones abiertas de la cuenta
            # y anula los enlaces de restablecimiento pendientes.
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM reset_tokens WHERE user_id = ?", (user_id,))

    def check_password(self, user_id: int, password: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        return bool(row) and verify_password(password, row["password_hash"])

    def authenticate(self, email: str, password: str) -> tuple[User | None, str]:
        """(usuario, motivo). El motivo es solo para el registro interno; a la
        persona siempre se le muestra el mismo mensaje genérico."""
        normalized = normalize_email(email)
        now = time.time()
        with self._connect() as conn:
            row = (conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()
                   if normalized else None)
            if row is None:
                verify_password(password, _DUMMY_HASH)
                return None, "correo-desconocido"
            if row["locked_until"] > now:
                verify_password(password, _DUMMY_HASH)
                return None, "cuenta-bloqueada"
            if not verify_password(password, row["password_hash"]):
                # Incremento en la propia base (no «valor leído + 1»): varios intentos
                # simultáneos no pueden pisarse el contador y esquivar el bloqueo.
                conn.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?", (row["id"],))
                failures = conn.execute("SELECT failed_logins FROM users WHERE id = ?",
                                        (row["id"],)).fetchone()[0]
                if failures >= LOCK_AFTER_FAILURES:
                    extra = failures - LOCK_AFTER_FAILURES
                    conn.execute("UPDATE users SET locked_until = ? WHERE id = ?",
                                 (now + LOCK_SECONDS * (2 ** min(extra, 5)), row["id"]))
                return None, "clave-incorrecta"
            if row["status"] != "active":
                return None, f"cuenta-{row['status']}"
            conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0, last_login_at = ? WHERE id = ?",
                         (now, row["id"]))
        return self.get_user(row["id"]), "ok"

    # -- sesiones -------------------------------------------------------------

    def create_session(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE last_seen < ? OR created_at < ?",
                         (now - SESSION_IDLE_SECONDS, now - SESSION_ABSOLUTE_SECONDS))
            conn.execute("INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen)"
                         " VALUES (?, ?, ?, ?, ?)",
                         (_sha256(token), user_id, secrets.token_urlsafe(32), now, now))
        return token

    def get_session(self, token: str | None) -> Session | None:
        if not token or len(token) > 128:
            return None
        now = time.time()
        token_hash = _sha256(token)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT s.csrf_token, s.created_at, s.last_seen, u.* FROM sessions s"
                " JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (token_hash,),
            ).fetchone()
            if row is None:
                return None
            expired = (now - row["last_seen"] > SESSION_IDLE_SECONDS
                       or now - row["created_at"] > SESSION_ABSOLUTE_SECONDS)
            if expired or row["status"] != "active":
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
            if now - row["last_seen"] > 60:
                conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash))
        return Session(user=self._user(row), csrf_token=row["csrf_token"], created_at=row["created_at"])

    def delete_session(self, token: str | None) -> None:
        if token:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_sha256(token),))

    def delete_user_sessions(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    # -- restablecimiento de contraseña --------------------------------------

    def create_reset_token(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        with self._connect() as conn:
            conn.execute("DELETE FROM reset_tokens WHERE user_id = ? OR expires_at < ?", (user_id, time.time()))
            conn.execute("INSERT INTO reset_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                         (_sha256(token), user_id, time.time() + RESET_TOKEN_SECONDS))
        return token

    def reset_token_user(self, token: str | None) -> User | None:
        if not token or len(token) > 128:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT user_id FROM reset_tokens WHERE token_hash = ? AND used = 0"
                               " AND expires_at > ?", (_sha256(token), time.time())).fetchone()
        return self.get_user(row["user_id"]) if row else None

    def consume_reset_token(self, token: str, password: str) -> User:
        invalid = "El enlace no es válido o ya venció. Pide uno nuevo a quien administra la plataforma."
        user = self.reset_token_user(token)
        if user is None:
            raise AccountError(invalid)
        # La contraseña se valida antes de gastar el enlace: si no sirve, el enlace sigue vigente.
        problem = password_problem(password, email=user.email)
        if problem:
            raise AccountError(problem)
        # Un solo uso de verdad: el enlace se marca como usado en una única sentencia
        # condicional. Dos envíos simultáneos no pueden cambiar la contraseña dos veces.
        with self._connect() as conn:
            claimed = conn.execute("UPDATE reset_tokens SET used = 1 WHERE token_hash = ? AND used = 0"
                                   " AND expires_at > ?", (_sha256(token), time.time())).rowcount
        if claimed != 1:
            raise AccountError(invalid)
        self.set_password(user.id, password)
        return user

    # -- límites de intentos --------------------------------------------------

    def record_attempt(self, kind: str, key: str) -> None:
        with self._connect() as conn:
            conn.execute("INSERT INTO attempts (kind, key, at) VALUES (?, ?, ?)", (kind, key[:200], time.time()))

    def count_attempts(self, kind: str, key: str, window_seconds: float) -> int:
        cutoff = time.time() - window_seconds
        with self._connect() as conn:
            conn.execute("DELETE FROM attempts WHERE at < ?", (time.time() - 86400,))
            return conn.execute("SELECT COUNT(*) FROM attempts WHERE kind = ? AND key = ? AND at >= ?",
                                (kind, key[:200], cutoff)).fetchone()[0]

    # -- configuración inicial ------------------------------------------------

    def ensure_setup_key(self) -> str | None:
        """Si aún no hay cuentas, genera una clave de configuración de un solo
        uso y la devuelve (para mostrarla en la consola del servidor). Solo se
        guarda su hash."""
        if self.count_users():
            return None
        key = secrets.token_urlsafe(18)
        with self._connect() as conn:
            conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('setup_key', ?)", (_sha256(key),))
        return key

    def check_setup_key(self, key: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = 'setup_key'").fetchone()
        return bool(row and key) and hmac.compare_digest(row["value"], _sha256(key))

    def clear_setup_key(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM settings WHERE key = 'setup_key'")

    # -- registro de seguridad ------------------------------------------------

    def log(self, event: str, *, user_id: int | None = None, ip: str = "", detail: str = "") -> None:
        with self._connect() as conn:
            conn.execute("INSERT INTO audit_log (at, user_id, event, ip, detail) VALUES (?, ?, ?, ?, ?)",
                         (time.time(), user_id, event[:60], ip[:64], detail[:300]))

    def recent_events(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT at, user_id, event, ip, detail FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


# -- archivos por cuenta --------------------------------------------------------

def accounts_path_for(main_db: Path) -> Path:
    main_db = Path(main_db)
    return main_db.with_name(f"{main_db.stem}.cuentas.db")


def user_store_path(main_db: Path, db_file: str | None) -> Path:
    """Ruta del archivo de datos de una cuenta. Rechaza cualquier valor que no
    sea exactamente el marcador principal o ``u<número>.db``: un nombre con
    separadores o ``..`` nunca llega al sistema de archivos."""
    main_db = Path(main_db)
    if db_file == MAIN_STORE:
        return main_db
    if not db_file or not _USER_DB_RE.match(db_file):
        raise ValueError("archivo de datos de cuenta inválido")
    folder = (main_db.parent / "usuarios").resolve()
    path = (folder / db_file).resolve()
    if path.parent != folder:
        raise ValueError("archivo de datos de cuenta inválido")
    return path


def restrict_permissions(path: Path) -> None:
    """Solo el usuario del sistema que ejecuta el servidor puede leer el archivo.
    En Windows chmod solo controla "solo lectura"; los permisos reales los da
    la carpeta del perfil (ver informe)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
