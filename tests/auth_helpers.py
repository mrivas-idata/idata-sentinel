"""Sesiones reales para los tests de la app web.

No se desactiva la autenticación: se crea una cuenta ficticia en la base de
cuentas temporal del test y se abre una sesión con el mismo mecanismo que usa
/ingresar (token aleatorio, hash en la base, cookie HttpOnly).
"""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

from idata_sentinel.interfaces.webapp import SESSION_COOKIE, create_app

#: Contraseña ficticia solo para pruebas (cumple la política de longitud).
TEST_PASSWORD = "frase-de-prueba-larga-2026"


def make_user(app, email: str, *, admin: bool = False, main_store: bool = False):
    accounts = app.state.accounts
    return accounts.create_user(email=email, password=TEST_PASSWORD, role="admin" if admin else "user",
                                status="active", main_store=main_store)


def login(client: TestClient, user) -> TestClient:
    client.cookies.set(SESSION_COOKIE, client.app.state.accounts.create_session(user.id))
    return client


def owner_client(store, **kwargs) -> TestClient:
    """Cliente con sesión de la cuenta administradora dueña de `store` (la base
    principal), como queda una instalación tras la configuración inicial."""
    follow = kwargs.pop("follow_redirects", True)
    app = create_app(store=store, **kwargs)
    owner = app.state.accounts.main_store_owner() or make_user(app, "admin@prueba.test", admin=True, main_store=True)
    return login(TestClient(app, follow_redirects=follow), owner)


def csrf_of(client: TestClient, path: str = "/") -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text).group(1)


def scan_store(path, **kwargs):
    """Almacén de análisis para pruebas. En modo PostgreSQL de prueba
    (IDATA_SENTINEL_TEST_PG=1) es el de la cuenta dueña de la base principal,
    creada si aún no existe; si no, un archivo SQLite como siempre."""
    import os

    from idata_sentinel.storage.accounts import AccountStore, accounts_path_for
    from idata_sentinel.storage.db import ScanStore
    if os.environ.get("IDATA_SENTINEL_TEST_PG") != "1":
        return ScanStore(path, **kwargs)
    accounts = AccountStore(accounts_path_for(path))
    owner = accounts.main_store_owner() or accounts.create_user(
        email="admin@prueba.test", password=TEST_PASSWORD, role="admin", status="active", main_store=True)
    return ScanStore(path, owner=owner.id, **kwargs)
