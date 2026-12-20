"""acquire.py — Adquisición del código a QUARANTINE (no se ejecuta nada del proyecto).

Fuentes:
  - upload (zip_upload/source_upload): extracción SEGURA con archive.safe_extract (Zip Slip/bomba/etc.).
  - git (github/gitlab/repository_url): git clone GUARDADO — SSRF pre-check, hooks/submodules DESHABILITADOS,
    protocolos file/ext prohibidos, env sin secretos, timeout + rlimits (cpu/mem/fsize/nproc).

NOTA DE SEGURIDAD (honesta): el clone corre en un subproceso de ESTE contenedor, no en una VM aislada. Es un
stopgap: los hooks/submodules off + límites reducen el riesgo, pero PRODUCCIÓN debe correr la adquisición en el
worker aislado con egress filtrado (ver docs/CODE-SCOPE-SECURITY.md). Los uploads NO ejecutan nada (seguros).
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from codeanalysis import ssrf, archive, validate


@dataclass
class AcquireResult:
    ok: bool
    reason: str = ""
    commit_sha: str = ""
    source_hash: str = ""
    files: int = 0
    rejected: list[str] = field(default_factory=list)
    nested_archives: list[str] = field(default_factory=list)


def _tree_hash(root: Path) -> str:
    """Hash reproducible del árbol (rutas + contenido), para asociar el análisis a una versión exacta."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = str(p.relative_to(root)).replace("\\", "/")
            h.update(rel.encode("utf-8"))
            try:
                h.update(p.read_bytes()[:1_000_000])
            except Exception:
                pass
    return h.hexdigest()


def acquire_upload(archive_path: str, dest_dir: str,
                   limits: archive.ExtractLimits | None = None) -> AcquireResult:
    """Extrae un ZIP/TAR subido de forma segura a quarantine y valida el árbol."""
    dest = Path(dest_dir)
    ex = archive.safe_extract(archive_path, str(dest), limits)
    if not ex.ok:
        return AcquireResult(False, f"extracción rechazada: {ex.reason}", rejected=ex.rejected)
    tr = validate.validate_tree(str(dest))
    if not tr.ok:
        return AcquireResult(False, f"árbol inválido: {tr.reason}", rejected=ex.rejected,
                             nested_archives=ex.nested_archives)
    return AcquireResult(True, "", source_hash=_tree_hash(dest), files=ex.files,
                         rejected=ex.rejected, nested_archives=ex.nested_archives)


def _rlimits(max_cpu_s: int, max_mem_bytes: int, max_fsize_bytes: int, max_nproc: int):
    def _apply():
        import resource
        for res, val in ((resource.RLIMIT_CPU, max_cpu_s),
                         (resource.RLIMIT_AS, max_mem_bytes),
                         (resource.RLIMIT_FSIZE, max_fsize_bytes),
                         (resource.RLIMIT_NPROC, max_nproc)):
            try:
                resource.setrlimit(res, (val, val))
            except Exception:
                pass
    return _apply


def acquire_git(url: str, dest_dir: str, timeout_s: int = 120,
                max_mem_mb: int = 1024, max_fsize_mb: int = 500) -> AcquireResult:
    """Clona un repo de forma guardada. SSRF pre-check + hooks/submodules OFF + límites. NO ejecuta el proyecto."""
    chk = ssrf.validate_repo_url(url)
    if not chk.ok:
        return AcquireResult(False, f"URL rechazada (SSRF): {chk.reason}")
    if not shutil.which("git"):
        return AcquireResult(False, "git no disponible")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    env = {                                   # env MÍNIMO: sin secretos, sin config del sistema
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(dest.parent),
        "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ALLOW_PROTOCOL": "https:http:git",
    }
    cmd = ["git",
           "-c", "core.hooksPath=/dev/null",                  # NUNCA ejecutar hooks del repo
           "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
           "-c", "submodule.recurse=false",
           "clone", "--depth", "1", "--no-tags", "--single-branch",
           "--", url, str(dest / "src")]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1, timeout_s), env=env,
                           preexec_fn=_rlimits(timeout_s, max_mem_mb * 1024 * 1024,
                                               max_fsize_mb * 1024 * 1024, 256))
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        return AcquireResult(False, f"timeout de clone ({timeout_s}s)")
    except Exception as e:  # noqa: BLE001
        return AcquireResult(False, f"error de clone: {e}")
    if p.returncode != 0:
        return AcquireResult(False, f"git clone falló: {(p.stderr or '')[:300]}")
    srcdir = dest / "src"
    # commit exacto (reproducibilidad)
    commit = ""
    try:
        rp = subprocess.run(["git", "-C", str(srcdir), "rev-parse", "HEAD"], capture_output=True,
                            text=True, timeout=20, env=env)
        commit = (rp.stdout or "").strip()
    except Exception:
        pass
    shutil.rmtree(srcdir / ".git", ignore_errors=True)         # sacamos .git (hooks/objetos) del quarantine
    tr = validate.validate_tree(str(srcdir))
    if not tr.ok:
        return AcquireResult(False, f"árbol inválido: {tr.reason}", commit_sha=commit)
    return AcquireResult(True, "", commit_sha=commit, source_hash=_tree_hash(srcdir), files=tr.files)
