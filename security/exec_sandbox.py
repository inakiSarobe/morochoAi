"""exec_sandbox.py — Ejecutor aislado (Fase 1, versión simple).

Dos defensas sobre los comandos que lanza el agente (el tool `sh` de pentest_server y
las herramientas del arsenal en tools_forge), en línea con el modelo de BaaRai:

  1) ENTORNO POR ALLOWLIST (safe_env): el comando NO hereda el entorno del proceso.
     Se arma un env mínimo con solo lo necesario (PATH, locale, HOME del workspace).
     Así las API keys / credenciales de la app (ANTHROPIC_API_KEY, tokens, secretos,
     config del motor) NO quedan al alcance del comando.

  2) USUARIO SIN PRIVILEGIOS (drop_privs_preexec): si el contenedor define un usuario
     no-root (RTAI_RUNNER_UID/GID, o un usuario llamado 'runner') y el server corre como
     root, el comando baja a ese uid/gid antes de ejecutarse. Si no hay runner o no somos
     root (ej: dev local), NO hace nada y el comando corre igual que antes (sin romper).

Endurecer después: namespaces/cgroups o un contenedor efímero por comando.
"""
from __future__ import annotations

import os
from pathlib import Path

# Variables de entorno que SÍ se le pasan al comando (todo lo demás se descarta).
_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "TMPDIR")
_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def safe_env(home: "str | Path | None" = None, extra: "dict | None" = None) -> dict:
    """Entorno mínimo (allowlist) para un comando del agente. Sin secretos de la app."""
    env: dict = {}
    for k in _ENV_ALLOWLIST:
        v = os.environ.get(k)
        if v:
            env[k] = v
    env.setdefault("PATH", _DEFAULT_PATH)
    env.setdefault("LANG", "C.UTF-8")
    # HOME apunta al workspace (no al home del server): aísla config/credenciales por engagement.
    env["HOME"] = str(home) if home else "/tmp"
    if extra:
        for k, v in extra.items():
            if v is not None:
                env[str(k)] = str(v)
    return env


def _runner_ids() -> "tuple[int, int] | None":
    """uid/gid del usuario sin privilegios, si está configurado. None si no."""
    uid = os.environ.get("RTAI_RUNNER_UID")
    gid = os.environ.get("RTAI_RUNNER_GID")
    if uid and uid.isdigit():
        return int(uid), int(gid) if (gid and gid.isdigit()) else int(uid)
    try:
        import pwd
        p = pwd.getpwnam("runner")
        return p.pw_uid, p.pw_gid
    except Exception:
        return None


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def runner_active() -> bool:
    """True si realmente se van a bajar privilegios (hay runner + somos root)."""
    return _is_root() and _runner_ids() is not None


def drop_privs_preexec():
    """preexec_fn que baja a usuario sin privilegios, o None si no corresponde.

    None = el comando corre con el usuario actual (fallback seguro para dev/local)."""
    ids = _runner_ids()
    if ids is None or not _is_root():
        return None
    uid, gid = ids

    def _pre():  # corre en el proceso hijo, justo antes de exec
        try:
            os.setgroups([gid])
        except Exception:
            pass
        os.setgid(gid)
        os.setuid(uid)

    return _pre


def prepare_workspace(ws: "str | Path") -> None:
    """Deja el workspace escribible por el usuario sin privilegios (si está activo).

    El server crea el workspace como root; sin esto, el comando no-root no podría escribir."""
    ids = _runner_ids()
    if ids is None or not _is_root():
        return
    uid, gid = ids
    try:
        os.chown(str(ws), uid, gid)
    except Exception:
        pass
