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

import re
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


_PLATFORM_DATA_RE = re.compile(r"(?:/app)?/?data/[^\s\"';|&)>]*")


def command_touches_denied(command: str, engagement: str) -> tuple[bool, str]:
    """Defensa-en-profundidad para `sh`: bloquea comandos que referencian recursos sensibles de la
    plataforma (DB/credenciales/otros workspaces). No es un sandbox; complementa el confinamiento por cwd."""
    if not command:
        return False, ""
    for d in ("redteamai.db", "claude-accounts", ".pool_key", ".credentials.json", ".claude.json"):
        if d in command:
            return True, f"referencia a recurso sensible ({d})"
    ws = str(engagement_workspace(engagement).resolve())
    for m in _PLATFORM_DATA_RE.findall(command):
        # normaliza a ruta absoluta bajo /app para comparar contra el workspace propio
        abs_m = m if m.startswith("/app/") else ("/app/" + m.lstrip("/")) if m.lstrip("/").startswith("data/") else m
        if "data/workspaces/" in m or "/data/" in abs_m:
            if not abs_m.startswith(ws) and not m.startswith(ws):
                return True, f"acceso a datos de la plataforma fuera del workspace ({m})"
    return False, ""
