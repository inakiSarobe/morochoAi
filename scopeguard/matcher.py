"""
matcher.py — Lógica PURA del scope-guard (compartida por el backend y los servidores MCP).

POR QUÉ ACÁ (top-level, no en backend/app)
    El scope-guard es infraestructura de SEGURIDAD que usan dos mundos:
      - el backend (endpoint /scope-check, y validaciones de negocio),
      - los servidores MCP (antes de ejecutar CUALQUIER herramienta contra un objetivo).
    Ponerlo en un paquete de primer nivel evita que `mcp/` dependa del backend web. Es la MISMA
    lógica que se validó en la Fase 2 (tests en test_scope_guard.py); acá vive la implementación y
    `backend/app/services/scope_guard.py` sólo la re-exporta.

RESUMEN
    - normaliza el objetivo a un 'host' (saca esquema/puerto/path),
    - lo compara con cada scope AUTORIZADO según su tipo (domain/api/ip/cidr/url + wildcard *.x),
    - devuelve el scope que casó o None. Ante la duda, NO autoriza.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class ScopeEntry:
    """Scope mínimo para el matcher, desacoplado del ORM (así se testea sin base de datos)."""
    kind: str            # domain | api | ip | cidr | url  (+ wildcard vía value "*.x")
    value: str
    is_authorized: bool = True


def normalize_host(raw: str) -> str:
    """
    Extrae y normaliza el 'host' de un objetivo (minúsculas, sin puerto/esquema/path).
        "https://api.Empresa.com:443/login" -> "api.empresa.com"
        "API.empresa.com."                  -> "api.empresa.com"
        "10.0.0.5:8080"                     -> "10.0.0.5"
    """
    if not raw:
        return ""
    text = raw.strip().lower()
    if "://" in text:
        host = urlparse(text).hostname or ""
    else:
        host = text.split("/", 1)[0]
        if host.count(":") == 1:  # host:puerto (un solo ':')
            host = host.split(":", 1)[0]
    return host.rstrip(".")


def _target_ip(host: str):
    """Devuelve la IP si `host` ES una IP (v4/v6); si es dominio, None."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _matches_domain(host: str, domain: str) -> bool:
    """True si `host` es exactamente `domain` o un subdominio."""
    domain = domain.strip(".").lower()
    return host == domain or host.endswith("." + domain)


def _matches_wildcard(host: str, pattern: str) -> bool:
    """Patrón "*.empresa.com": cualquier subdominio (NO el apex)."""
    base = pattern[2:].strip(".").lower()
    return host.endswith("." + base)


def _is_cidr(value: str) -> bool:
    """True si `value` es una red CIDR (ej '10.0.0.0/24')."""
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _matches_single_scope(host: str, entry: ScopeEntry) -> bool:
    """Decide si `host` (ya normalizado) casa con UN scope autorizado.

    IMPORTANTE: el TIPO se infiere del VALUE, no del `kind` declarado por el operador. El `kind` de la
    UI suele venir mal (ej. un HOSTNAME cargado como 'ip' porque el engagement es "por IP") y eso hacía
    que el guard bloqueara el PROPIO objetivo autorizado. Inferir del value nunca ensancha el scope:
    solo interpreta bien lo que el operador escribió.
    """
    if not entry.is_authorized:
        return False
    value = entry.value.strip().lower()

    if value.startswith("*."):
        return _matches_wildcard(host, value)

    scope_host = normalize_host(value) if "://" in value else value

    if _is_cidr(value):                         # red CIDR
        target_ip = _target_ip(host)
        if target_ip is None:
            return False
        try:
            return target_ip in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False

    scope_ip = _target_ip(scope_host)
    if scope_ip is not None:                     # el value ES una IP
        target_ip = _target_ip(host)
        return target_ip is not None and target_ip == scope_ip

    # value es un dominio/host por NOMBRE (incluye el caso 'hostname mal etiquetado como ip').
    return _matches_domain(host, scope_host)


def match_scope(target: str, scopes: list[ScopeEntry]) -> ScopeEntry | None:
    """Devuelve el primer scope AUTORIZADO que casa con `target`, o None."""
    host = normalize_host(target)
    if not host:
        return None
    for entry in scopes:
        if _matches_single_scope(host, entry):
            return entry
    return None


def is_in_scope(target: str, scopes: list[ScopeEntry]) -> bool:
    """True si `target` está autorizado por algún scope."""
    return match_scope(target, scopes) is not None
