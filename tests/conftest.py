from __future__ import annotations

import pytest

from idata_sentinel.core.dns_resolver import DnsAnswer, DnsResolver
from idata_sentinel.core.http_client import HttpClient
from idata_sentinel.core.rate_limiter import RateLimiter
from idata_sentinel.core.robots import RobotsPolicy
from idata_sentinel.modules.vuln_identification.context import ScanContext


class FakeDnsResolver(DnsResolver):
    """Zona DNS en memoria. Hereda de `DnsResolver` y solo sustituye `query()`,
    así `records_for()`/`txt()` ejercitan el código real sin tocar la red."""

    def __init__(
        self,
        zone: dict[tuple[str, str], tuple[str, ...]] | None = None,
        nxdomains: tuple[str, ...] = (),
        unresolvable: tuple[tuple[str, str], ...] = (),
    ) -> None:
        super().__init__()
        self.zone = {(h.lower(), t.upper()): v for (h, t), v in (zone or {}).items()}
        self.nxdomains = {h.lower() for h in nxdomains}
        #: Pares (host, rtype) que simulan un timeout: la consulta no concluye.
        #: Permite ejercitar la distinción entre ausencia y fallo de medición.
        self.unresolvable = {(h.lower(), t.upper()) for h, t in unresolvable}
        self.queries: list[tuple[str, str]] = []

    async def query(self, host: str, rtype: str) -> DnsAnswer:
        host = host.rstrip(".").lower()
        rtype = rtype.upper()
        self.queries.append((host, rtype))
        if (host, rtype) in self.unresolvable:
            return DnsAnswer(failed=True)
        if host in self.nxdomains:
            return DnsAnswer(nxdomain=True)
        return DnsAnswer(values=self.zone.get((host, rtype), ()))


@pytest.fixture
def fake_dns():
    return FakeDnsResolver


@pytest.fixture
def fast_rate_limiter() -> RateLimiter:
    return RateLimiter(min_interval=0.0)


@pytest.fixture
def http_client() -> HttpClient:
    return HttpClient()


@pytest.fixture
def make_ctx(fast_rate_limiter, http_client):
    def _make(
        target: str = "https://example.test",
        mode: str = "passive",
        authorized: bool = False,
        audit_paths: tuple[str, ...] = (),
        audit_endpoints: tuple[str, ...] = (),
        hardening_baseline: dict | None = None,
        robots: RobotsPolicy | None = None,
    ) -> ScanContext:
        return ScanContext(
            target=target,
            host="example.test",
            mode=mode,
            http=http_client,
            rate_limiter=fast_rate_limiter,
            authorized=authorized,
            audit_paths=audit_paths,
            audit_endpoints=audit_endpoints,
            hardening_baseline=hardening_baseline or {},
            robots=robots or RobotsPolicy.empty(),
        )

    return _make


# -- Modo PostgreSQL de prueba --------------------------------------------------
# Con IDATA_SENTINEL_TEST_PG=1 las pruebas corren contra un PostgreSQL temporal
# local (pgserver, dependencia de desarrollo): nunca contra una base real. Cada
# prueba empieza con las tablas vacías y los datos iniciales del esquema.
import os as _os
import tempfile as _tempfile
from pathlib import Path as _Path

_PG_SCHEMA = _Path(__file__).resolve().parents[1] / "docs" / "supabase" / "esquema_supabase.sql"
_PG_TABLES = ("users", "sessions", "reset_tokens", "attempts", "settings", "audit_log", "credit_costs",
              "credit_plans", "credit_role_plans", "credit_plan_features", "credit_accounts", "credit_ledger",
              "credit_holds", "credit_tier_changes", "credit_user_overrides", "scan_metrics",
              "domain_verifications", "scans", "monitors", "archived_targets", "priority_profiles",
              "scan_priorities")


@pytest.fixture(scope="session")
def _pg_server():
    if _os.environ.get("IDATA_SENTINEL_TEST_PG") != "1":
        yield None
        return
    import pgserver
    import psycopg
    srv = pgserver.get_server(_Path(_tempfile.mkdtemp(prefix="sentinel-pgtest-")), cleanup_mode="stop")
    uri = srv.get_uri()
    with psycopg.connect(uri, autocommit=True) as conn:
        for role in ("anon", "authenticated"):  # existen en Supabase, no en un Postgres limpio
            conn.execute(f"DO $$ BEGIN CREATE ROLE {role}; EXCEPTION WHEN duplicate_object THEN NULL; END $$")
        conn.execute(_PG_SCHEMA.read_text(encoding="utf-8"))
    yield uri
    srv.cleanup()


@pytest.fixture(autouse=True)
def _pg_mode(_pg_server, monkeypatch):
    if _pg_server is None:
        yield
        return
    import psycopg
    with psycopg.connect(_pg_server, autocommit=True) as conn:
        conn.execute(f"TRUNCATE {', '.join(_PG_TABLES)} RESTART IDENTITY CASCADE")
        conn.execute(_PG_SCHEMA.read_text(encoding="utf-8"))
    monkeypatch.setenv("IDATA_SENTINEL_DATABASE_URL", _pg_server)
    yield
