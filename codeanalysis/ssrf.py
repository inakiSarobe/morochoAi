"""ssrf.py — Guard anti-SSRF para adquirir repositorios por URL (github/gitlab/repository_url).

La descarga de un repo desde una URL provista por el cliente es una superficie de SSRF: una URL podría
apuntar a `169.254.169.254` (metadata), a servicios internos, a la DB, al socket de Docker, etc. Este módulo
valida la URL de forma DEFENSIVA y determinística ANTES de tocar la red, y devuelve la(s) IP(s) resueltas
FIJADAS para que el fetcher se conecte a ESA IP (no re-resuelva → anti DNS-rebinding).

NO confía solo en el texto de la URL: resuelve DNS (A y AAAA) y valida CADA IP contra las redes bloqueadas.
Este guard es la 1ª capa; la 2ª es el egress filtrado del worker de adquisición (defensa en profundidad).
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

# esquemas permitidos para clonar/descargar
_ALLOWED_SCHEMES = {"https", "http", "git"}
# puertos permitidos (https/http/git). Cualquier otro → bloqueado (evita pivotear a servicios internos).
_ALLOWED_PORTS = {80, 443, 9418}
_MAX_REDIRECTS = 3

# hosts que NUNCA son objetivos válidos de adquisición
_BLOCKED_HOSTNAMES = {"localhost", "metadata", "metadata.google.internal",
                      "kubernetes.default", "kubernetes.default.svc"}


def _blocked_networks() -> list[ipaddress._BaseNetwork]:
    nets = [
        "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16",          # link-local + cloud metadata (AWS/GCP/Azure 169.254.169.254)
        "100.64.0.0/10",           # RFC6598 (CGNAT)
        "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4",             # multicast
        "240.0.0.0/4",             # reservado
        "255.255.255.255/32",
        "::1/128",                 # IPv6 loopback
        "fe80::/10",               # IPv6 link-local
        "fc00::/7",                # IPv6 ULA (privada)
        "::ffff:0:0/96",           # IPv4-mapped IPv6 (evita bypass ::ffff:169.254.169.254)
        "::/128", "64:ff9b::/96",  # unspecified + NAT64 (169.254 mapeable)
    ]
    return [ipaddress.ip_network(n) for n in nets]


_BLOCKED = _blocked_networks()


def ip_is_blocked(ip: str) -> tuple[bool, str]:
    """True si la IP cae en una red bloqueada (privada/loopback/metadata/link-local/…). Fail-closed si no parsea."""
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return True, f"IP no parseable: {ip!r}"
    # normaliza IPv4-mapped IPv6 (::ffff:a.b.c.d) a su IPv4 para no dejar pasar bypasses
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast \
            or addr.is_reserved or addr.is_unspecified:
        return True, f"IP en rango no permitido ({addr})"
    for net in _BLOCKED:
        if addr in net:
            return True, f"IP en red bloqueada {net} ({addr})"
    return False, ""


@dataclass
class UrlCheck:
    ok: bool
    reason: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    pinned_ips: list[str] = field(default_factory=list)   # IPs resueltas y VALIDADAS (para fijar la conexión)


def _resolve(host: str) -> list[str]:
    """Todas las IPs (A y AAAA) del host. Vacío si no resuelve."""
    out: list[str] = []
    try:
        for fam, _t, _p, _c, sa in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
            ip = sa[0]
            if ip not in out:
                out.append(ip)
    except Exception:
        pass
    return out


def validate_repo_url(url: str, resolver=_resolve) -> UrlCheck:
    """Valida una URL de repositorio contra SSRF. `resolver` inyectable (para tests). FAIL-CLOSED."""
    if not url or not isinstance(url, str) or len(url) > 2048:
        return UrlCheck(False, "URL vacía o demasiado larga")
    try:
        p = urlparse(url.strip())
    except Exception:
        return UrlCheck(False, "URL no parseable")
    scheme = (p.scheme or "").lower()
    if scheme not in _ALLOWED_SCHEMES:
        return UrlCheck(False, f"esquema no permitido: {scheme!r} (solo https/http/git)")
    if p.username or p.password:
        return UrlCheck(False, "no se permiten credenciales embebidas en la URL")
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return UrlCheck(False, "sin host")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local") \
            or host.endswith(".localhost"):
        return UrlCheck(False, f"host interno no permitido: {host}")
    try:
        port = p.port or (443 if scheme == "https" else 80 if scheme == "http" else 9418)
    except Exception:
        return UrlCheck(False, "puerto inválido")
    if port not in _ALLOWED_PORTS:
        return UrlCheck(False, f"puerto no permitido: {port}")
    # si el host YA es una IP literal, validarla directo (evita saltar la resolución)
    try:
        ipaddress.ip_address(host)
        blocked, why = ip_is_blocked(host)
        if blocked:
            return UrlCheck(False, f"IP literal bloqueada: {why}")
        return UrlCheck(True, "", scheme, host, port, [host])
    except ValueError:
        pass
    # resolver DNS y validar CADA IP (si alguna es privada → bloquear todo: anti DNS-rebinding parcial)
    ips = resolver(host)
    if not ips:
        return UrlCheck(False, f"el host no resuelve: {host}")
    for ip in ips:
        blocked, why = ip_is_blocked(ip)
        if blocked:
            return UrlCheck(False, f"host resuelve a IP no permitida ({why})")
    return UrlCheck(True, "", scheme, host, port, ips)


def validate_redirect_chain(urls: list[str], resolver=_resolve) -> UrlCheck:
    """Valida una cadena de redirects (cada hop debe pasar el guard). Tope de saltos."""
    if len(urls) > _MAX_REDIRECTS + 1:
        return UrlCheck(False, f"demasiados redirects ({len(urls) - 1} > {_MAX_REDIRECTS})")
    last = None
    for u in urls:
        last = validate_repo_url(u, resolver=resolver)
        if not last.ok:
            return UrlCheck(False, f"redirect a destino no permitido: {last.reason}")
    return last or UrlCheck(False, "cadena vacía")
