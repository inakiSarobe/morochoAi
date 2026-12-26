"""guard.py — Enforcement MECANICO de las RoE.

Lo usan los wrappers de herramientas (MCP) ANTES de ejecutar cualquier accion:
  1) el objetivo debe estar en el scope autorizado y NO en las exclusiones,
  2) la accion no debe caer en una categoria prohibida detectable por firma,
  3) metodos que mutan estado se bloquean si 'no_prod_writes'/prod_writes esta prohibido,
  4) firmas de DoS/stress/brute-force/destructivo se bloquean.

Ante la duda NO autoriza. El resto de las categorias (las que solo se pueden hacer cumplir
por criterio) viajan como reglas duras en el system prompt (ver roe/prompt.py).
"""
from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass

from scopeguard.matcher import ScopeEntry, match_scope, normalize_host
from .model import RoE, categories_catalog

STATE_CHANGING = {"POST", "PUT", "DELETE", "PATCH"}

# --- puente DNS: un hostname y su(s) IP(s) resueltas son el MISMO objetivo -----------------------
# Caso real: el operador autoriza la IP (o un DDNS como no-ip.biz) y el ataque usa la otra forma.
# Solo se consulta como FALLBACK cuando el match por nombre/IP falla, y se cachea para no repetir.
_DNS_CACHE: dict[str, tuple[frozenset[str], float]] = {}
_DNS_TTL = 300.0


def _resolve_ips(host: str) -> frozenset[str]:
    """IPs de `host` (best-effort, cacheado). Si `host` ya es una IP, se devuelve tal cual."""
    if not host:
        return frozenset()
    try:
        ipaddress.ip_address(host)
        return frozenset({host})
    except ValueError:
        pass
    now = time.time()
    hit = _DNS_CACHE.get(host)
    if hit and hit[1] > now:
        return hit[0]
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None):
            ips.add(info[4][0])
    except Exception:
        ips = set()
    fs = frozenset(ips)
    _DNS_CACHE[host] = (fs, now + _DNS_TTL)
    return fs


def _dns_bridge_allows(host: str, roe: RoE) -> bool:
    """True si el objetivo `host` resuelve a una IP autorizada por el scope (o si una entrada de scope
    por NOMBRE resuelve a la IP del objetivo). Reconcilia hostname<->IP para DDNS/no-ip/redirecciones.
    Nota de seguridad: esto acepta que un hostname y su IP resuelta sean el mismo objetivo; es el
    comportamiento esperado en un pentest autorizado donde el operador fijó el scope."""
    target_ips = _resolve_ips(host)
    if not target_ips:
        return False
    for s in roe.scope_entries():
        val = (s.get("value") or "").strip().lower()
        if not val or val.startswith("*."):
            continue
        if "/" in val:                                  # CIDR
            try:
                net = ipaddress.ip_network(val, strict=False)
                if any(ipaddress.ip_address(ip) in net for ip in target_ips):
                    return True
            except ValueError:
                pass
            continue
        scope_host = normalize_host(val) if "://" in val else val
        if target_ips & _resolve_ips(scope_host):       # IP directa o hostname resuelto
            return True
    return False


@dataclass
class Decision:
    allow: bool
    reason: str = ""
    category: str = ""

    def to_dict(self) -> dict:
        return {"allow": self.allow, "reason": self.reason, "category": self.category}


def _out_entries(roe: RoE) -> list[ScopeEntry]:
    return [ScopeEntry(kind="domain", value=p) for p in roe.scope_out]


def check_target(target: str, roe: RoE) -> Decision:
    """El objetivo debe estar dentro del scope autorizado y fuera de las exclusiones."""
    host = normalize_host(target)
    if not host:
        return Decision(False, f"Objetivo invalido: {target!r}")
    # exclusiones primero (tienen prioridad)
    if roe.scope_out and match_scope(target, _out_entries(roe)):
        return Decision(False, f"'{host}' esta en la lista de EXCLUSIONES del scope.", "third_party")
    entries = [ScopeEntry(kind=s["kind"], value=s["value"], is_authorized=True)
               for s in roe.scope_entries()]
    if match_scope(target, entries):
        return Decision(True, f"'{host}' autorizado por el scope.")
    # FALLBACK: hostname y su IP resuelta son el mismo objetivo (DDNS/no-ip, IP autorizada, etc.).
    if _dns_bridge_allows(host, roe):
        return Decision(True, f"'{host}' autorizado (resuelve a una IP/host del scope).")
    return Decision(False,
                    f"'{host}' NO esta en el scope autorizado. Objetivos permitidos: "
                    + ", ".join(s['value'] for s in roe.scope_entries()),
                    "third_party")


def _catalog_map() -> dict[str, dict]:
    return {c["id"]: c for c in categories_catalog()}


def check_action(roe: RoE, *, tool: str = "", command: str = "",
                 method: str = "", target: str = "") -> Decision:
    """Detecta si una accion propuesta cae en una categoria prohibida (por firma)."""
    blob = " ".join([tool or "", command or "", method or "", target or ""]).lower()
    cat = _catalog_map()

    # 1) metodos que mutan estado en produccion
    m = (method or "").upper()
    if m in STATE_CHANGING and (roe.stability.no_prod_writes or "prod_writes" in roe.forbidden):
        return Decision(False,
                        f"Metodo {m} bloqueado: las RoE prohiben escrituras/mutaciones en produccion.",
                        "prod_writes")

    # 2) firmas de categorias prohibidas con enforce 'tool'
    for cid in roe.forbidden:
        meta = cat.get(cid)
        if not meta or "tool" not in meta.get("enforce", []):
            continue
        for sig in meta.get("signals", []):
            if sig.lower() in blob:
                return Decision(False,
                                f"Accion bloqueada por RoE (categoria '{meta['label']}'): "
                                f"coincide con la firma '{sig}'.", cid)

    # 3) topes de concurrencia / rate declarados en el comando (ddos/estabilidad)
    if ("ddos" in roe.forbidden) or roe.stability.no_stress:
        import re
        cmd = command or ""
        # flags LARGOS e inequívocos de concurrencia: se chequean SIEMPRE.
        conc_patterns = [r"--threads\s+(\d+)", r"--concurrency\s+(\d+)"]
        # flags CORTOS ambiguos (-c / -t): SOLO si el comando invoca un scanner que los usa para
        # concurrencia. Si no, 'head -c 500', 'curl -c cookie.txt', 'grep -c', 'tar -c' darían un
        # falso positivo (p.ej. 'head -c 500' leído como 500 conexiones).
        _SCANNERS = ("nuclei", "ffuf", "httpx", "feroxbuster", "gobuster", "wfuzz",
                     "masscan", "dirsearch", "katana", "dalfox", "subfinder", "sqlmap")
        low = cmd.lower()
        if any(re.search(rf"(?:^|[\s;|&(]){re.escape(s)}(?:\s|$)", low) for s in _SCANNERS):
            conc_patterns += [r"(?:^|\s)-c\s+(\d+)", r"(?:^|\s)-t\s+(\d+)"]
        for pat in conc_patterns:
            for n in re.findall(pat, cmd):
                if int(n) > roe.stability.max_concurrency:
                    return Decision(False,
                                    f"Concurrencia {n} excede el maximo permitido "
                                    f"({roe.stability.max_concurrency}) por estabilidad.", "ddos")
        for n in re.findall(r"(?:-rate|--rate|--rps)\s+(\d+)", cmd):
            if int(n) > roe.stability.max_rps:
                return Decision(False,
                                f"Rate {n} rps excede el maximo permitido "
                                f"({roe.stability.max_rps}) por estabilidad.", "ddos")
    return Decision(True, "Accion dentro de las RoE.")


def check(roe: RoE, *, tool: str = "", command: str = "",
          method: str = "", target: str = "") -> Decision:
    """Chequeo completo: scope del objetivo + categoria de la accion."""
    if target:
        d = check_target(target, roe)
        if not d.allow:
            return d
    return check_action(roe, tool=tool, command=command, method=method, target=target)
