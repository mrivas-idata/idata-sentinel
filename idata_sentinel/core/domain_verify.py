"""Verificación de propiedad de un dominio para la auditoría autorizada.

Dos métodos, ambos pasivos y de solo lectura:

* **DNS**: un registro TXT en el dominio con ``idata-sentinel-verificacion=<código>``.
  Prueba control del DNS: cubre el dominio y sus subdominios.
* **Archivo**: ``https://<dominio>/.well-known/idata-sentinel.txt`` con el código.
  Prueba control de ese sitio web: cubre solo ese nombre exacto.

Seguridad
---------
* Solo nombres de dominio (nunca IPs, ``localhost`` ni nombres internos).
* La descarga del archivo usa `HttpClient`, cuyo transporte valida cada
  conexión contra redes privadas y **se conecta a la IP ya validada** (sin
  segunda resolución: evita *DNS rebinding*). Además: solo HTTPS, **sin seguir
  redirecciones**, una sola petición, tiempo límite corto y se lee como máximo
  4 KB de la respuesta.
* El código se compara de forma exacta y en tiempo constante.
"""
from __future__ import annotations

import hmac
import re
import secrets

from idata_sentinel.core.dns_resolver import DnsResolver
from idata_sentinel.core.http_client import HttpClient
from idata_sentinel.core.net_guard import literal_ip

TXT_PREFIX = "idata-sentinel-verificacion="
WELL_KNOWN_PATH = "/.well-known/idata-sentinel.txt"
VALID_DAYS = 90
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".test",
                   ".invalid", ".example", ".arpa")


def new_token() -> str:
    return secrets.token_urlsafe(24)


def normalize_domain(raw: str) -> str:
    """Nombre de dominio público en minúsculas (IDNA), o ValueError con un mensaje apto para mostrar."""
    value = (raw or "").strip().lower()
    for prefix in ("https://", "http://"):
        if value.startswith(prefix):
            value = value[len(prefix):]
    value = value.split("/", 1)[0].rstrip(".")
    if not value or len(value) > 253 or any(c in value for c in "@:?#[] \t"):
        raise ValueError("Escribe solo el dominio, por ejemplo ejemplo.cl")
    if literal_ip(value) is not None:
        raise ValueError("Se verifican dominios, no direcciones IP.")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("El dominio no es válido.") from None
    labels = value.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        raise ValueError("El dominio no es válido.")
    if value == "localhost" or value.endswith(_LOCAL_SUFFIXES):
        raise ValueError("Solo se pueden verificar dominios públicos.")
    return value


def covers(verified_domain: str, method: str, host: str) -> bool:
    """¿Una verificación de `verified_domain` cubre `host`?"""
    host = host.rstrip(".").lower()
    if host == verified_domain:
        return True
    return method == "dns" and host.endswith("." + verified_domain)


async def check_dns(domain: str, token: str, *, resolver: DnsResolver | None = None) -> tuple[bool, str]:
    answer = await (resolver or DnsResolver(timeout=5.0)).txt(domain)
    if answer.failed:
        return False, "No se pudo consultar el DNS del dominio. Inténtalo en unos minutos."
    expected = TXT_PREFIX + token
    if any(hmac.compare_digest(v.strip(), expected) for v in answer.values):
        return True, "Registro TXT encontrado."
    return False, "No se encontró el registro TXT con el código (los cambios de DNS pueden tardar en propagarse)."


async def check_file(domain: str, token: str, *, client: HttpClient | None = None) -> tuple[bool, str]:
    url = f"https://{domain}{WELL_KNOWN_PATH}"
    own = client is None
    http = client or HttpClient(max_requests_per_domain=1)
    try:
        outcome = await http.get(url, follow_redirects=False, timeout=8.0)
    finally:
        if own:
            await http.aclose()
    if not outcome.ok:
        return False, "No se pudo descargar el archivo de verificación por HTTPS."
    response = outcome.response
    if 300 <= response.status_code < 400:
        return False, "El archivo responde con una redirección: por seguridad no se siguen redirecciones."
    if response.status_code != 200:
        return False, f"El archivo no está disponible (respuesta {response.status_code})."
    text = response.content[:4096].decode("utf-8", errors="replace")
    if any(hmac.compare_digest(line.strip(), token) for line in text.splitlines()):
        return True, "Archivo de verificación encontrado."
    return False, "El archivo existe, pero no contiene el código de verificación."
