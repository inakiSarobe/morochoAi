#!/usr/bin/env python3
"""roe_guard_hook.py — Hook PreToolUse: hace cumplir las RoE en CADA accion de Claude.

Claude Code invoca este hook antes de ejecutar Bash / WebFetch / etc. Recibe JSON por stdin
(tool_name, tool_input). Extrae los objetivos (URLs/hosts/IPs) del comando y valida:
  - que cada objetivo este en el scope autorizado y fuera de exclusiones,
  - que la accion no caiga en una categoria prohibida (firma) ni viole estabilidad.
Si algo viola las RoE -> exit 2 + motivo por stderr (Claude lo ve y NO ejecuta). Si esta OK -> exit 0.

La RoE activa se lee de $RTAI_ROE_FILE (la escribe el backend por cada job).
Ante la duda sobre un objetivo reconocible fuera de scope, DENIEGA.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from roe.model import roe_from_dict, default_roe   # noqa: E402
from roe import guard                              # noqa: E402

URL_RE = re.compile(r"https?://[^\s\"'`<>|\\]+", re.IGNORECASE)
# host/ip tras flags de OBJETIVO explicitos LARGOS (--url/--target/--host): intención inequívoca.
# OJO: NO metemos '-u' acá — es AMBIGUO (curl -u user:pass = credenciales; sort/uniq -u = unique;
# solo nuclei/httpx/ffuf -u = URL) → se maneja aparte exigiendo TLD válido (ver UFLAG_RE).
HOSTFLAG_RE = re.compile(r"(?:--url|--target|--host)\s+([^\s\"'`|<>]+)", re.IGNORECASE)
UFLAG_RE = re.compile(r"(?:^|\s)-u\s+([^\s\"'`|<>]+)", re.IGNORECASE)
BAREHOST_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)
# dominio de un EMAIL (localpart@dominio): es el dato de una credencial/cuenta de prueba, NO un destino
# de red → nunca es un objetivo (a menos que además aparezca como URL/flag explícito, que sí se evalúa).
EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)
# valor de un header (-H "X-Forwarded-For: 1.2.3.4", -H "Host: x"): NO es adónde curl conecta (conecta a
# la URL) → un host/IP ahí es DATO del request (spoof de IP, host-header injection = tests legítimos).
HEADER_RE = re.compile(r"(?:-H|--header)\s+(?P<q>['\"]).*?(?P=q)", re.IGNORECASE)

# dominios de infraestructura/paquetes que NO son objetivos (evita falsos positivos de scope).
# Incluye proveedores de EMAIL DESECHABLE: son la cuenta de prueba del operador (leer el inbox para
# links de verificación/reset es parte legítima del test), NO objetivos a atacar.
IGNORE_HOSTS = {
    "github.com", "raw.githubusercontent.com", "githubusercontent.com", "pypi.org",
    "files.pythonhosted.org", "registry.npmjs.org", "npmjs.com", "golang.org", "proxy.golang.org",
    "crates.io", "localhost", "127.0.0.1", "0.0.0.0", "example.com",
    # email desechable (infra de prueba, no objetivos):
    "yopmail.com", "yopmail.net", "yopmail.fr", "mailinator.com", "guerrillamail.com",
    "guerrillamail.info", "sharklasers.com", "grr.la", "temp-mail.org", "10minutemail.com",
    "getnada.com", "trashmail.com", "maildrop.cc", "mohmal.com", "dropmail.me", "inboxkitten.com",
    "tempmail.com", "mailtm.com", "1secmail.com",
}


def _is_ignored(host: str) -> bool:
    """True si el host es infraestructura ignorada (match exacto o subdominio, ej: www.yopmail.com)."""
    return any(host == d or host.endswith("." + d) for d in IGNORE_HOSTS)


# TLDs plausibles para validar HOSTS SUELTOS (word.word) y no confundir código con dominios.
# Cualquier TLD de 2 letras se acepta (casi todos son ccTLD reales: .ar .pl .do .io .co …) + gTLDs comunes.
# Así 'json.load' / 'elmah.axd' / 'login.aspx' (TLD inválido) NO se toman como host, pero 'target.com' sí.
_GTLD = {
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro", "xyz", "tech",
    "dev", "app", "cloud", "online", "site", "store", "shop", "blog", "news", "live", "world",
    "space", "website", "digital", "systems", "network", "security", "software", "ninja", "io",
}


def _valid_tld(host: str) -> bool:
    """El último segmento parece un TLD real (2 letras = ccTLD genérico, o gTLD conocido)."""
    tld = host.rsplit(".", 1)[-1]
    return len(tld) == 2 or tld in _GTLD


def _load_roe():
    f = os.environ.get("RTAI_ROE_FILE", "")
    if f and Path(f).exists():
        try:
            return roe_from_dict(json.loads(Path(f).read_text(encoding="utf-8")))
        except Exception:
            pass
    return default_roe()


def _hostname(token: str) -> str:
    t = token.strip().strip("\"'`,);")
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].split("?", 1)[0]
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.lower().rstrip(".")


def _extract_targets(text: str) -> list[str]:
    # objetivos EXPLÍCITOS: URLs http(s):// (SIEMPRE, incluso dentro de un header) y flags de destino
    # LARGOS (--url/--target/--host). '-u' es ambiguo → va aparte exigiendo TLD válido (UFLAG_RE).
    explicit = URL_RE.findall(text) + HOSTFLAG_RE.findall(text)
    uflag = UFLAG_RE.findall(text)
    # Dominios/IPs que aparecen SOLO como DATO (no como destino de red) NO son objetivos, para no bloquear
    # el trabajo legítimo (ej: mandar la credencial de prueba `cliente@empresa.com` al login del target,
    # o spoofear un X-Forwarded-For para probar el rate limit):
    #   • dominio de un email (localpart@dominio) → cuenta de prueba, no algo a atacar.
    #   • host/IP dentro del valor de un header (-H "…: host/ip") → es dato del request, no el destino.
    #   • host embebido en una ruta de archivo (/seg/host.tld) → es un path, no un destino.
    # Si el MISMO host además aparece como URL/flag explícito, ese uso sí se evalúa (loop 'explicit').
    email_domains = {m.lower() for m in EMAIL_RE.findall(text)}
    header_spans = [(m.start(), m.end()) for m in HEADER_RE.finditer(text)]

    def _in_header(pos: int) -> bool:
        return any(a <= pos < b for a, b in header_spans)

    hosts: list[str] = []
    seen: set[str] = set()

    def _consider(token: str, require_tld: bool) -> None:
        h = _hostname(token)
        if not h or _is_ignored(h) or h in seen:
            return
        # archivos/handlers mal detectados como host (belt-and-suspenders con la validación de TLD).
        if re.search(r"\.(py|sh|js|txt|json|md|log|csv|xml|html?|yml|yaml|conf|"
                     r"axd|aspx|asp|ashx|asmx|svc|jsp|jspx|cfm|cgi|phtml|phps?)$", h):
            return
        if require_tld and not _valid_tld(h):
            return   # ej: 'json.load', 'obj.method', 'sort -u echo' → no es un dominio, no bloquea
        seen.add(h)
        hosts.append(token if "://" in token else h)

    for f in explicit:
        _consider(f, require_tld=False)
    for f in uflag:
        _consider(f, require_tld=True)   # '-u X': solo cuenta si X parece host/URL (TLD válido o ://)
    # hosts SUELTOS (word.word): ruidosos (código, rutas, EMAILS, headers) → exigen TLD válido, y se
    # saltan si son el dominio de un email, van dentro de una ruta, o dentro del valor de un header.
    for m in BAREHOST_RE.finditer(text):
        tok = m.group(0)
        h = tok.lower().rstrip(".")
        prev = text[m.start() - 1] if m.start() > 0 else ""
        if prev == "@" or h in email_domains:
            continue                     # dominio de email = credencial/dato, no objetivo de red
        if prev == "/":
            continue                     # segmento de ruta (/app/.../host.tld) = no es destino de red
        if _in_header(m.start()):
            continue                     # host/IP dentro de un header (-H "…") = dato, no destino
        _consider(tok, require_tld=True)
    return hosts


def _deny(reason: str):
    sys.stderr.write("RoE BLOCK: " + reason + "\n")
    sys.exit(2)


def _nudge(reason: str):
    """Bloqueo por EFICIENCIA (no es RoE): frena una acción que quemaría contexto y sugiere la
    herramienta reductora. Claude ve el motivo y reintenta con la tool barata."""
    sys.stderr.write("EFICIENCIA: " + reason + "\n")
    sys.exit(2)


READ_BIG = 30_000    # bytes (~600 líneas): por encima, leer entero quema contexto
BASH_BIG = 40_000    # bytes: cat/less/more de algo más grande = bomba de tokens


def _filesize(path: str) -> int | None:
    """Tamaño del archivo probando la ruta tal cual y relativa al cwd del hook. None si no se resuelve."""
    if not path:
        return None
    cands = [path, os.path.join(os.getcwd(), path)]
    for c in cands:
        try:
            if os.path.isfile(c):
                return os.path.getsize(c)
        except Exception:
            pass
    return None


def _bash_bomb_reason(cmd: str) -> str | None:
    """Detecta volcados de archivos GRANDES verificando el tamaño real (sin falsos positivos).
    Solo la familia cat/less/more/bat/tac: son bombas de tokens inequívocas. grep -r / find quedan a
    criterio del prompt (no se puede saber el tamaño de salida de antemano)."""
    for pth in re.findall(r"\b(?:cat|bat|tac|less|more)\s+([^\s|;&><)]+)", cmd):
        if pth.startswith("-"):
            continue
        sz = _filesize(pth)
        if sz is not None and sz > BASH_BIG:
            return (f"«{pth}» pesa {sz // 1024}KB; volcarlo entero te come contexto. Usá "
                    f"mcp__redteamai__sh('cat {pth}', focus='<lo que buscás>') que reduce la salida, "
                    f"o mcp__redteamai__read_code('{pth}', question='...') si es código.")
    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        # FAIL-CLOSED (Fase 0): el hook solo corre para tools que tocan el mundo/archivos (matcher
        # Bash|WebFetch|WebSearch|Read). Si no podemos evaluar el payload, DENEGAMOS en vez de permitir.
        sys.stderr.write("RoE BLOCK: no se pudo evaluar la accion (payload invalido) -> fail-closed\n")
        return 2

    tool = payload.get("tool_name", "")
    tinput = payload.get("tool_input", {}) or {}

    # EFICIENCIA: lectura de archivo grande → redirigir a read_code (no toca red, no es RoE)
    if tool == "Read":
        if tinput.get("offset") or tinput.get("limit"):
            return 0   # lectura acotada (rango puntual) → OK
        fp = tinput.get("file_path", "")
        sz = _filesize(fp)
        if sz is not None and sz > READ_BIG:
            _nudge(f"«{os.path.basename(fp)}» pesa {sz // 1024}KB. No lo leas entero: usá "
                   f"mcp__redteamai__read_code(path='{fp}', question='<qué buscás>') para el mapa "
                   f"estructural + solo lo relevante, o Read con offset/limit para una parte puntual.")
        return 0

    command = ""
    method = ""
    if tool == "Bash":
        command = tinput.get("command", "")
    elif tool in ("WebFetch", "WebSearch"):
        command = tinput.get("url", "") or tinput.get("query", "")
    else:
        # otras tools (Write/Grep/Glob/Edit) no tocan la red -> permitir
        return 0

    roe = _load_roe()

    # 1) categorias por firma + estabilidad (aplica aunque no haya target claro)
    dact = guard.check_action(roe, tool=tool, command=command, method=method)
    if not dact.allow:
        _deny(dact.reason)

    # 2) objetivos: cada host reconocible debe estar en scope
    for tgt in _extract_targets(command):
        dt = guard.check_target(tgt, roe)
        if not dt.allow:
            _deny(dt.reason)

    # 3) EFICIENCIA (después de la RoE): volcado de archivo grande → sugerir sh/read_code
    if tool == "Bash":
        why = _bash_bomb_reason(command)
        if why:
            _nudge(why)

    return 0


if __name__ == "__main__":
    sys.exit(main())
