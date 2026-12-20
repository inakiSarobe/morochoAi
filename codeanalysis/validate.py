"""validate.py — Validación de un árbol de código ya adquirido (extraído/clonado/subido).

Corre DESPUÉS de la extracción/clonado, sobre el árbol en quarantine. Detecta y reporta:
  - symlinks (incluyendo los que escapan del árbol) → riesgo de lectura fuera del workspace.
  - archivos especiales (device/fifo/socket) → no deben existir en código.
  - tamaño total / individual, cantidad de archivos, profundidad de paths.
  - binarios/ejecutables (se flaggean, no se ejecutan).
No CONFÍA en la extensión ni en el Content-Type: mira el contenido real (magic bytes) para clasificar.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

_BIN_MAGICS = [b"\x7fELF", b"MZ", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa", b"\xcf\xfa\xed\xfe"]


@dataclass
class TreeLimits:
    max_total_bytes: int = 500 * 1024 * 1024
    max_file_bytes: int = 100 * 1024 * 1024
    max_files: int = 50_000
    max_depth: int = 30


@dataclass
class TreeReport:
    ok: bool
    reason: str = ""
    files: int = 0
    total_bytes: int = 0
    symlinks: list[str] = field(default_factory=list)
    special: list[str] = field(default_factory=list)
    escaping_symlinks: list[str] = field(default_factory=list)
    binaries: list[str] = field(default_factory=list)
    oversized: list[str] = field(default_factory=list)


def _looks_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(512)
    except Exception:
        return False
    if any(head.startswith(m) for m in _BIN_MAGICS):
        return True
    return b"\x00" in head        # NUL byte → binario (heurística estándar)


def validate_tree(root: str, limits: TreeLimits | None = None) -> TreeReport:
    limits = limits or TreeLimits()
    rootp = Path(root).resolve()
    rep = TreeReport(ok=True)
    if not rootp.exists() or not rootp.is_dir():
        return TreeReport(False, "el árbol no existe o no es un directorio")
    for dirpath, dirnames, filenames in os.walk(rootp, followlinks=False):
        depth = len(Path(dirpath).resolve().relative_to(rootp).parts)
        if depth > limits.max_depth:
            return TreeReport(False, f"profundidad de directorios excede el máximo ({limits.max_depth})")
        for nm in list(dirnames) + filenames:
            full = Path(dirpath) / nm
            rel = str(full.relative_to(rootp))
            try:
                st = full.lstat()
            except OSError:
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                rep.symlinks.append(rel)
                try:                                   # ¿el symlink escapa del árbol?
                    resolved = full.resolve()
                    resolved.relative_to(rootp)
                except Exception:
                    rep.escaping_symlinks.append(rel)
                continue
            if stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
                rep.special.append(rel); continue
            if nm in filenames and stat.S_ISREG(mode):
                rep.files += 1
                rep.total_bytes += st.st_size
                if st.st_size > limits.max_file_bytes:
                    rep.oversized.append(rel)
                if rep.files > limits.max_files:
                    return TreeReport(False, f"demasiados archivos (> {limits.max_files})", files=rep.files)
                if rep.total_bytes > limits.max_total_bytes:
                    return TreeReport(False, f"tamaño total excede el máximo (> {limits.max_total_bytes} B)")
                if _looks_binary(full):
                    rep.binaries.append(rel)
    # los symlinks que escapan o los archivos especiales son motivo de RECHAZO fuerte (no solo warning)
    if rep.escaping_symlinks:
        return TreeReport(False, f"symlinks que escapan del árbol: {rep.escaping_symlinks[:5]}",
                          files=rep.files, total_bytes=rep.total_bytes,
                          symlinks=rep.symlinks, escaping_symlinks=rep.escaping_symlinks, special=rep.special)
    if rep.special:
        return TreeReport(False, f"archivos especiales presentes: {rep.special[:5]}",
                          files=rep.files, total_bytes=rep.total_bytes, special=rep.special)
    return rep
