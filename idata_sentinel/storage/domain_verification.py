"""Verificaciones de dominio por cuenta (tabla `domain_verifications`, base de cuentas).

Cada cuenta verifica sus propios dominios: una verificación de otra cuenta nunca
sirve. Las verificaciones vencen a los 90 días y no se borran (quedan como historial).
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path

from idata_sentinel.storage import pg
from idata_sentinel.core.domain_verify import VALID_DAYS, covers, new_token, normalize_domain

DAY = 86400.0


class DomainVerifications:
    def __init__(self, path: Path | str, *, clock=time.time) -> None:
        self.path = Path(path)
        self.clock = clock
        self._pg = pg.database_url()

    def _connect(self) -> sqlite3.Connection:
        if self._pg:
            return pg.connect(self._pg)  # type: ignore[return-value]
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _row(self, r: sqlite3.Row) -> dict:
        now = self.clock()
        d = dict(r)
        d["valid"] = d["status"] == "verified" and (d["expires_at"] or 0) > now
        d["state"] = ("Verificado" if d["valid"] else "Vencido" if d["status"] == "verified"
                      else "Revocado" if d["status"] == "revoked" else "Pendiente")
        return d

    def request(self, user_id: int, raw_domain: str) -> dict:
        """Crea (o reutiliza) la solicitud y devuelve el código a publicar."""
        domain = normalize_domain(raw_domain)
        now = self.clock()
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT * FROM domain_verifications WHERE user_id = ? AND domain = ?",
                               (user_id, domain)).fetchone()
            if row is None:
                conn.execute("INSERT INTO domain_verifications (user_id, domain, token, created_at)"
                             " VALUES (?, ?, ?, ?)", (user_id, domain, new_token(), now))
            elif row["status"] == "revoked" or (row["status"] == "verified" and (row["expires_at"] or 0) <= now):
                # Renovación: código nuevo; la verificación anterior queda registrada en `verified_at`.
                conn.execute("UPDATE domain_verifications SET token = ?, status = 'pending', created_at = ?"
                             " WHERE id = ?", (new_token(), now, row["id"]))
            row = conn.execute("SELECT * FROM domain_verifications WHERE user_id = ? AND domain = ?",
                               (user_id, domain)).fetchone()
        return self._row(row)

    def get(self, user_id: int, verification_id: int) -> dict | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM domain_verifications WHERE id = ? AND user_id = ?",
                               (verification_id, user_id)).fetchone()
        return self._row(row) if row else None

    def list(self, user_id: int) -> list[dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM domain_verifications WHERE user_id = ? ORDER BY domain",
                                (user_id,)).fetchall()
        return [self._row(r) for r in rows]

    def record_check(self, user_id: int, verification_id: int, *, ok: bool, method: str, message: str) -> None:
        now = self.clock()
        with closing(self._connect()) as conn, conn:
            if ok:
                conn.execute("UPDATE domain_verifications SET status = 'verified', method = ?, verified_at = ?,"
                             " expires_at = ?, last_check_at = ?, last_result = ? WHERE id = ? AND user_id = ?",
                             (method, now, now + VALID_DAYS * DAY, now, message[:200], verification_id, user_id))
            else:
                conn.execute("UPDATE domain_verifications SET last_check_at = ?, last_result = ?"
                             " WHERE id = ? AND user_id = ?", (now, message[:200], verification_id, user_id))

    def revoke(self, user_id: int, verification_id: int) -> bool:
        with closing(self._connect()) as conn, conn:
            return conn.execute("UPDATE domain_verifications SET status = 'revoked' WHERE id = ? AND user_id = ?"
                                " AND status != 'revoked'", (verification_id, user_id)).rowcount > 0

    def is_verified(self, user_id: int, host: str) -> bool:
        """¿La cuenta tiene una verificación vigente que cubra este nombre?"""
        return not self.unverified(user_id, [host])

    def unverified(self, user_id: int, hosts) -> list[str]:
        """Nombres de `hosts` que la cuenta NO tiene verificados. Una sola consulta,
        aunque se pidan muchos nombres (el alcance lo escribe la persona)."""
        valid = [v for v in self.list(user_id) if v["valid"]]
        missing = []
        for raw in hosts:
            host = (raw or "").rstrip(".").lower()
            if host and host not in missing and not any(covers(v["domain"], v["method"] or "", host) for v in valid):
                missing.append(host)
        return missing
