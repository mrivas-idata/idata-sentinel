"""Protección SSRF: el escáner solo se conecta a direcciones públicas de Internet.

Quien usa la plataforma escribe la URL a analizar. Sin esta barrera, una URL
como ``http://169.254.169.254/`` (metadatos de la nube), ``http://127.0.0.1:...``
o un dominio que *resuelve* a una IP interna haría que el servidor consultara
su propia red interna y devolviera el contenido en el informe.

Por eso la validación se hace **en el momento de conectar**, no solo al
recibir el formulario:

* se resuelve el nombre, se descartan las IP no públicas y se conecta
  **a la IP ya validada** (no se vuelve a resolver: evita *DNS rebinding*);
* cada redirección abre su conexión por el mismo camino, así que una
  redirección hacia una red interna también se bloquea;
* el cifrado TLS sigue usando el nombre original (SNI y certificado).

Para un entorno de desarrollo que necesite analizar una red local se puede
definir ``IDATA_SENTINEL_PERMITIR_REDES_PRIVADAS=1``. Nunca en producción.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import typing

import httpcore
from httpcore._backends.auto import AutoBackend
from httpcore._backends.base import SOCKET_OPTION, AsyncNetworkBackend, AsyncNetworkStream

logger = logging.getLogger(__name__)

ALLOW_PRIVATE_ENV = "IDATA_SENTINEL_PERMITIR_REDES_PRIVADAS"

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

#: Rangos que ``is_global`` ya excluye, listados de forma explícita para que la
#: regla no dependa de la versión de Python y quede documentada.
_BLOCKED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",          # "esta red"
    "10.0.0.0/8",         # privada
    "100.64.0.0/10",      # NAT de operador (CGNAT)
    "127.0.0.0/8",        # loopback
    "169.254.0.0/16",     # link-local (incluye metadatos de la nube 169.254.169.254)
    "172.16.0.0/12",      # privada
    "192.0.0.0/24",       # asignaciones IETF
    "192.168.0.0/16",     # privada
    "198.18.0.0/15",      # pruebas de rendimiento
    "224.0.0.0/4",        # multicast
    "240.0.0.0/4",        # reservada / broadcast
    "::/128", "::1/128",  # no especificada / loopback
    "fc00::/7",           # IPv6 privada (ULA)
    "fe80::/10",          # IPv6 link-local
    "ff00::/8",           # IPv6 multicast
    "64:ff9b:1::/48",     # traducción local
))


class BlockedDestinationError(httpcore.ConnectError, OSError):
    """El destino resuelve a una dirección no pública: la conexión no se abre.

    Es también OSError para que el código que ya maneja "no se pudo conectar"
    (sockets directos, como el check TLS) lo trate igual, sin caerse."""


def private_targets_allowed() -> bool:
    return os.environ.get(ALLOW_PRIVATE_ENV, "").strip().lower() in {"1", "si", "sí", "true", "yes"}


def is_public_ip(ip: IPAddress | str) -> bool:
    """True solo si la IP es enrutable en Internet público."""
    if isinstance(ip, str):
        try:
            ip = ipaddress.ip_address(ip.strip("[]").split("%")[0])
        except ValueError:
            return False
    if isinstance(ip, ipaddress.IPv6Address):
        # ::ffff:127.0.0.1 y similares se evalúan como la IPv4 que esconden.
        if ip.ipv4_mapped is not None:
            return is_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and not is_public_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            return False
    if any(ip in net for net in _BLOCKED_NETWORKS if net.version == ip.version):
        return False
    return bool(ip.is_global) and not ip.is_multicast


def literal_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%")[0])
    except ValueError:
        return None


def _filter_public(host: str, infos: list[tuple]) -> list[str]:
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise BlockedDestinationError(f"No se pudo resolver {host!r}.")
    if private_targets_allowed():
        return addresses
    blocked = [a for a in addresses if not is_public_ip(a)]
    if blocked:
        # Si el nombre resuelve a CUALQUIER IP interna se rechaza completo:
        # un DNS que mezcla una pública y una privada es justo el truco de rebinding.
        logger.warning("Destino bloqueado (SSRF): %s resuelve a una red no pública", host)
        raise BlockedDestinationError(
            f"{host!r} apunta a una red privada o interna; solo se analizan sitios públicos."
        )
    return addresses


async def resolve_public(host: str, port: int) -> list[str]:
    """IPs públicas para ``host``; lanza BlockedDestinationError si no las hay."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise BlockedDestinationError(f"No se pudo resolver {host!r}.") from exc
    return _filter_public(host, infos)


def resolve_public_sync(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise BlockedDestinationError(f"No se pudo resolver {host!r}.") from exc
    return _filter_public(host, infos)


def guarded_create_connection(host: str, port: int, timeout: float) -> socket.socket:
    """``socket.create_connection`` que solo conecta a IPs públicas ya validadas."""
    last_error: OSError | None = None
    for address in resolve_public_sync(host, port):
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last_error = exc
    raise last_error or OSError(f"No se pudo conectar a {host!r}.")


class GuardedNetworkBackend(AsyncNetworkBackend):
    """Backend de red de httpcore que valida cada conexión TCP antes de abrirla."""

    def __init__(self) -> None:
        self._inner = AutoBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        addresses = await resolve_public(host, port)
        last_error: Exception | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address, port, timeout=timeout,
                    local_address=local_address, socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
        raise last_error or httpcore.ConnectError(f"No se pudo conectar a {host!r}.")

    async def connect_unix_socket(self, path: str, timeout: float | None = None,
                                  socket_options: typing.Iterable[SOCKET_OPTION] | None = None,
                                  ) -> AsyncNetworkStream:
        raise BlockedDestinationError("Los sockets locales no son un destino permitido.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def guarded_transport(**kwargs) -> "httpx.AsyncHTTPTransport":  # noqa: F821
    """Transporte httpx con el backend de red protegido instalado."""
    import httpx

    transport = httpx.AsyncHTTPTransport(**kwargs)
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        # Si una versión futura de httpcore cambia su interior, se falla cerrado.
        raise RuntimeError("No se pudo instalar la protección de red (httpcore incompatible).")
    pool._network_backend = GuardedNetworkBackend()
    return transport
