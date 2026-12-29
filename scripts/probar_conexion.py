"""Prueba de solo lectura de IDATA_SENTINEL_DATABASE_URL: conecta y cuenta las tablas
principales. No escribe nada ni muestra la cadena de conexión."""
import os
import sys

import psycopg

try:
    with psycopg.connect(os.environ["IDATA_SENTINEL_DATABASE_URL"], connect_timeout=20) as conn:
        n = conn.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public'"
                         " AND table_name IN ('users', 'scans', 'credit_plans')").fetchone()[0]
    print("TABLAS", n)
except Exception:  # noqa: BLE001 - sin detalles: podrían incluir el servidor o el usuario
    print("SIN-CONEXION")
    sys.exit(1)
