"""paths.py — Política CENTRAL de acceso a archivos para el gateway de tools (Fase 0 / contención).

Cierra las vulnerabilidades de aislamiento (T4/T5 del review):
  - Confina la lectura/escritura de las tools MCP al WORKSPACE del engagement (+ /tmp).
  - NIEGA explícitamente recursos de la plataforma: la DB multi-tenant, credenciales, otros workspaces,
    el resto del árbol de datos de /app.

Determinístico y FAIL-CLOSED: si una ruta no se puede resolver, se DENIEGA. Resuelve symlinks (`resolve()`)
para que un enlace dentro del workspace no permita escapar a un recurso sensible.

Nota (alcance honesto): para la tool `sh` (shell arbitrario) esto es defensa-en-profundidad basada en
inspección del comando — no reemplaza un sandbox de SO (namespaces/usuario sin privilegios), que es una
fase posterior. Para `read_code`/`local_read` (que abren una ruta concreta) el control es robusto.
"""
from __future__ import annotations

import os
import posixpath
import re
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_WS_ROOT = ROOT / "data" / "workspaces"
_TMP = Path("/tmp")

# substrings SIEMPRE denegados (aunque la ruta pareciera caer dentro de un dir permitido)
_DENY_SUBSTR = (
    "/data/redteamai.db", "data/redteamai.db",
    "/data/claude-accounts", "data/claude-accounts",
    "/data/.pool_key", "data/.pool_key",
    ".credentials.json", ".claude.json",
)

_KEEP = "-_.abcdefghijklmnopqrstuvwxyz0123456789"


def _safe(engagement: str) -> str:
    n = "".join(c for c in (engagement or "default").lower().replace(" ", "-") if c in _KEEP)
    return n or "default"


def engagement_workspace(engagement: str) -> Path:
    """Workspace del engagement (mismo criterio que web/claude_cmd.py:_safe/_workspace)."""
    return _WS_ROOT / _safe(engagement)


def _resolve(path: str) -> Path | None:
    try:
        return Path(path).resolve()
    except Exception:
        return None


def is_allowed(path: str, engagement: str, mode: str = "read") -> tuple[bool, str]:
    """True sólo si `path` cae dentro del workspace del engagement o de /tmp, y no es un recurso denegado.
    FAIL-CLOSED: ante cualquier duda, deniega."""
    if not path:
        return False, "ruta vacía"
    p = _resolve(path)
    if p is None:
        return False, "ruta no resoluble"
    s = str(p)
    for d in _DENY_SUBSTR:
        if d in s or d in path:
            return False, f"recurso protegido de la plataforma ({d})"
    ws = engagement_workspace(engagement).resolve()
    try:
        in_ws = (p == ws) or (ws in p.parents)
    except Exception:
        in_ws = False
    in_tmp = (p == _TMP) or (_TMP in p.parents)
    if in_ws or in_tmp:
        return True, ""
    return False, "fuera del workspace del engagement y de /tmp"


# ---- Filtro de comandos (tool `sh`) ----
# Regla: se bloquea SOLO lo que apunta a los datos de ESTA plataforma. Lo ajeno pasa siempre: URLs, hosts sin
# http://, rutas del objetivo (/data/...), cuerpos y cabeceras de un request, scripts que las mencionan, etc.
# Por eso no se busca la palabra "data/": se averigua a qué archivo LOCAL apunta cada ruta del comando.

# Dónde viven los datos de la plataforma (la ruta real y la del contenedor)
_DATA_DIRS = tuple(dict.fromkeys((str(ROOT / "data"), "/app/data")))
# Qué guarda la plataforma ahí (además de lo que exista en disco en el momento)
_DATA_NAMES = frozenset({"workspaces", "claude-accounts", "code", "roe", "intel_cache", "redteamai.db",
                         "allchats.db", "data_policy.json", ".pool_key", ".fw_key"})
# Nombres propios de la plataforma: fuera de una URL o de un request, se bloquean en cualquier carpeta
_SENSITIVE = ("redteamai.db", "claude-accounts", ".pool_key", ".credentials.json", ".claude.json")

# URL de red (http, ws, ftp...). file:// y php:// NO entran: leen archivos de esta máquina. Se corta en
# ; | < > ( ) y el & sólo sigue si es de la query (&x=), así no se traga un comando pegado atrás.
_NET_URL = re.compile(
    r"(?i)(?<![a-z0-9+.\-])(?:https?|wss?|ftps?|sftp|ssh|git|gopher|dict|ldaps?|smb|rtsp|telnet|tcp|udp|socks\w*"
    r"|redis|mysql|postgres(?:ql)?|mongodb|amqps?|mqtts?|s3)://(?=[^\s/'\"])"
    r"(?:[^\s'\"`;|<>()&\\]|&(?=[\w.\-\[\]%]+=))*")
# host sin esquema: target.com/x, 10.0.0.5:8080/x, localhost/x, web:3000/x
_NET_HOST = re.compile(
    r"(?i)(?:localhost|\[[0-9a-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9_\-]+\.)+[a-z][a-z0-9\-]+|[\w.\-]+(?=:\d))"
    r"(?::[\w${}]+)?[/?#]")
# opciones cuyo valor viaja al objetivo tal cual (con @ o < leen un archivo de acá: ésas sí se revisan)
_SENT = {
    "curl": re.compile(r"-[sSkiLvgf]*[dHAeXF]|--(?:data(?:-\w+)?|json|header|user-agent|referer|request"
                       r"|request-target|form|form-string|url-query)"),
    "wget": re.compile(r"-U|--(?:post-data|body-data|header|user-agent|referer|method)"),
    "ffuf": re.compile(r"-[dHXb]"),
    "sqlmap": re.compile(r"-H|--(?:data|cookie|headers?|user-agent|referer)"),
}
_SENT_INLINE = re.compile(r"-[dH].|--[\w-]+=")            # -d'...'  --data=...
_BEFORE_PROG = re.compile(r"(?s)do|then|else|elif|if|while|until|!|\{|time|timeout|sudo|nohup|env|command|exec|xargs"
                          r"|nice|proxychains\d?|-.*|\d+[smh]?|\w+=.*")

_PLAIN = re.compile(r"[^\s'\"\\`$;|&<>()#]+")              # tramo sin nada especial para la shell
_VAR = re.compile(r"\$\{[^{}]*\}|\$\w+|\$|\{\w+\}")       # $X  ${X}  $(...)  {X} de un f-string
_LEAD_VARS = re.compile(rf"(?:{_VAR.pattern})*")
_UNKNOWN = "\x01"                                          # marca "acá va el valor de una variable"
_ANY = re.compile(rf"[*?\[{_UNKNOWN}]")                    # comodín o variable: puede ser cualquier nombre
_CD_OUT = re.compile(                                      # cd ..  /  cd $X  /  cd -: no se sabe dónde quedó
    r"\b(?:cd|pushd|chdir)\b[\s('\"]{0,9}(?:-(?:\s|$)|[^\s;&|)'\"]{0,300}?(?:\.\.|[$*?`\[]))")


def _shell_commands(command: str) -> list[list[str]]:
    """Separa el comando como lo haría la shell: por cada comando simple, sus palabras ya sin comillas.
    Lo de adentro de $(...) o `...` sale como otro comando y en su lugar queda un `$` (valor desconocido)."""
    out: list[list[str]] = []
    stack: list[tuple] = []            # lo que quedó a medio leer al entrar en un $(...) o `...`
    args: list[str] = []               # palabras del comando actual
    cur: list[str] | None = None       # tramos de la palabra actual
    quote = closer = ""                # comilla abierta / con qué se cierra la sustitución actual
    depth = 0                          # paréntesis comunes abiertos
    i, n = 0, len(command)

    def end_word():
        nonlocal cur
        if cur is not None:
            args.append("".join(cur))
            cur = None

    def end_command():
        nonlocal args
        end_word()
        if args:
            out.append(args)
            args = []

    while i < n:
        if quote == "'":                                    # entre comillas simples todo es texto
            end = command.find("'", i)
            end = n if end < 0 else end
            cur.append(command[i:end])
            quote, i = "", end + 1
            continue
        plain = _PLAIN.match(command, i)
        if plain:
            cur = cur or []
            cur.append(plain.group())
            i = plain.end()
            continue
        c, i = command[i], i + 1
        nxt = command[i:i + 1]
        if c == "\\" and nxt:
            i += 1
            if nxt != "\n":                                 # \<enter> sólo continúa la línea
                cur = cur or []
                cur.append("\\" + nxt if quote and nxt not in '$`"\\' else nxt)
        elif c == closer and (c == "`" or not (quote or depth)):
            end_command()
            args, cur, quote, closer, depth = stack.pop()
            cur = cur or []
            cur.append("$")
        elif c == "`" or (c == "$" and nxt == "("):
            i += c == "$"
            stack.append((args, cur, quote, closer, depth))
            args, cur, quote, closer, depth = [], None, "", "`" if c == "`" else ")", 0
        elif quote:
            if c == '"':
                quote = ""
            else:
                cur.append(c)
        elif c in "'\"":
            quote, cur = c, cur or []
        elif c == "#" and cur is None:                      # comentario: un apóstrofo acá no abre comillas
            end = command.find("\n", i)
            end = n if end < 0 else end
            args.extend(re.split(r"[\s'\"`]+", command[i:end]))
            i = end
        elif c in "<>" or c.isspace() and c != "\n" or c == "&" and (nxt == ">" or command[i - 2:i - 1] in ("<", ">")):
            end_word()
        elif c in ";|&\n()":
            depth = max(0, depth + (c == "(") - (c == ")"))
            end_command()
        else:                                               # $ o # sueltos
            cur = cur or []
            cur.append(c)
    while True:
        end_command()
        if not stack:
            return out
        args, cur = stack.pop()[:2]


def _local_tokens(command: str, level: int = 0) -> list[str]:
    """Trozos del comando que pueden ser rutas de ESTA máquina: sin URLs, sin hosts y sin lo que se le manda
    al objetivo. El código entre comillas (bash -c '...', python -c, heredocs) se vuelve a leer como comando."""
    out: list[str] = []
    for args in _shell_commands(command):
        prog = next((posixpath.basename(a) for a in args if not _BEFORE_PROG.fullmatch(a)), "")
        sent, word = _SENT.get(prog), ""
        for a in args:
            opt, word = word, a
            if sent and "@" not in a and "<" not in a and (
                    sent.fullmatch(opt) or _SENT_INLINE.match(a) and sent.match(a)):
                continue
            text = re.sub(r"(?i)\bfile://[^/\s]*|\?(?=[\w.\-\[\]%]+=)", " ", _NET_URL.sub(" ", a))
            for t in re.split(r"[\s'\"`;|<>(),=&@\\]+", text):
                if not (_NET_HOST.match(t) and ".." not in t.split("/")):
                    out.extend(p for p in t.split(":") if p)
            if level < 3 and re.search(r"[\s<]", a):
                out.extend(_local_tokens(a, level + 1))
    return out


def _parts(path: str) -> list[str]:
    return [x for x in path.split("/") if x]


def _roots_named(tokens: list[str], command: str, ws: str) -> set[str]:
    """Carpetas que contienen a data/ y desde las que el comando puede estar leyendo (`cd /app`, `R=/app`)."""
    named = [_parts(posixpath.normpath(t if t[0] == "/" else f"{ws}/{t}"))
             for t in (re.sub(r"^-[\w-]*(?=/)", "", t) for t in tokens) if t[0] == "/" or ".." in t.split("/")]
    lost = _CD_OUT.search(command)
    roots = set()
    for d in _DATA_DIRS:
        above = _parts(d)[:-1]
        for k in range(len(above) + 1):
            if lost or any(len(p) == k and all(map(fnmatchcase, above, p)) for p in named):
                roots.add("/" + "/".join(above[:k]))
    return roots


def _as_paths(token: str, ws: str, roots: set[str]) -> list[tuple[str, bool]]:
    """Rutas absolutas a las que puede apuntar un trozo → [(ruta, si está escrita en forma explícita)].
    Una ruta relativa sale del workspace propio (ahí corre `sh`) o de una carpeta que el comando nombra."""
    t = re.sub(r"^[-+][\w-]*(?=/)", "", token)              # -o/ruta  -T/ruta  ${X:-/ruta}
    lead = _LEAD_VARS.match(t).end()
    t = _VAR.sub(_UNKNOWN, t[lead:]).replace("{", "").replace("}", "")
    if "data" not in t.split("/") or not (lead or "/" in t):
        return []
    if t.startswith("~/"):
        return [(f"{ws}/{t[2:]}", False)]                    # HOME = workspace propio
    if t.startswith("/") and not lead:
        return [(t, True)]
    bases = [(ws, False)] + [(r, True) for r in roots] + ([("", True)] if lead else [])
    return [(f"{b}/{t}", explicit) for b, explicit in bases]


def _is_platform_data(path: str, explicit: bool, own: tuple[str, ...]) -> bool:
    """¿La ruta cae en los datos de la plataforma, fuera del workspace propio? Resuelve `..` y symlinks."""
    path = re.sub(r"/+", "/", path)
    path = re.sub(r"^/proc/[^/]+/(root|cwd)(?=/)", lambda m: str(ROOT) if m[1] == "cwd" else "", path)
    for p in {posixpath.normpath(path), os.path.realpath(path)}:
        if any(p == w or p.startswith(w + "/") for w in own):
            continue
        parts = _parts(p)
        for base in map(_parts, _DATA_DIRS):
            k = len(base)
            if parts[k - 1:k] != ["data"] or not all(
                    fnmatchcase(b, x.replace(_UNKNOWN, "*")) for b, x in zip(base, parts)):
                continue
            first, second = (parts[k:] + ["", ""])[:2]
            if not first or _ANY.search(first):
                if not any(_UNKNOWN in x for x in parts[:k]):   # /$a/data/$b puede ser cualquier cosa del objetivo
                    return True
            elif first == "workspaces" and not explicit and second and not _ANY.search(second):
                if os.path.lexists(_WS_ROOT / second):          # ../otro/data/x: sólo si ese workspace existe acá
                    return True
            elif first in _DATA_NAMES or os.path.lexists(ROOT / "data" / first):
                return True
    return False


def command_touches_denied(command: str, engagement: str) -> tuple[bool, str]:
    """Defensa-en-profundidad para `sh`: bloquea comandos que apuntan a recursos de la plataforma (DB,
    credenciales, otros workspaces, el resto de data/). No es un sandbox; complementa el confinamiento por cwd.
    Lo que es del objetivo NO se bloquea, se llame como se llame (ver la regla arriba)."""
    command = re.sub(r"\$\{IFS[^{}]*\}|\$IFS\b", " ", (command or "").replace("\x00", ""))
    plain = re.sub(r"[\\'\"\n]", "", command)
    if "data" not in plain and not any(d in plain for d in _SENSITIVE):
        return False, ""
    tokens = list(dict.fromkeys(_local_tokens(command)))
    for t in tokens:
        for d in _SENSITIVE:
            if d in t and not re.fullmatch(r"/[^/]+", t):    # "/.claude.json" suelto es una ruta del objetivo
                return True, f"referencia a recurso sensible ({d})"
    own = (str(engagement_workspace(engagement).resolve()), str(engagement_workspace(engagement)))
    roots = _roots_named(tokens, command, own[0])
    for t in tokens:
        for path, explicit in _as_paths(t, own[0], roots):
            if _is_platform_data(path, explicit, own):
                return True, f"acceso a datos de la plataforma fuera del workspace ({t[:120]})"
    return False, ""
