"""archive.py — Extracción SEGURA de archivos comprimidos (ZIP/TAR) subidos por el cliente.

Un archivo del cliente es hostil por defecto. Protege contra:
  - Zip Slip / path traversal   → cada entrada se resuelve y DEBE quedar dentro del destino.
  - Absolute paths              → rechazados.
  - Symlinks / hardlinks        → rechazados (evita escapes por enlace).
  - Archivos especiales         → (device/fifo/socket en TAR) rechazados; solo regular files + dirs.
  - Decompression bombs         → topes de tamaño total, tamaño por archivo, cantidad y RATIO de compresión.
  - Profundidad excesiva de paths.
  - Nested archives             → se DETECTAN y NO se auto-extraen (se listan; el pipeline decide).

NUNCA usa `extractall()`. Valida y escribe entrada por entrada, y ENFORZA los límites durante el streaming
(no confía en el tamaño declarado por el header, que puede mentir).
"""
from __future__ import annotations

import os
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

_NESTED_EXT = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war")


@dataclass
class ExtractLimits:
    max_total_bytes: int = 500 * 1024 * 1024     # 500 MB descomprimido
    max_file_bytes: int = 100 * 1024 * 1024      # 100 MB por archivo
    max_files: int = 50_000
    max_ratio: int = 200                         # tamaño_descomprimido / comprimido por archivo
    max_depth: int = 30                          # profundidad de directorios


@dataclass
class ExtractResult:
    ok: bool
    reason: str = ""
    files: int = 0
    total_bytes: int = 0
    nested_archives: list[str] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)


def _safe_member_path(dest: Path, name: str, limits: ExtractLimits) -> Path | None:
    """Devuelve la ruta destino segura para `name`, o None si es traversal/absoluta/profunda."""
    name = (name or "").replace("\\", "/")
    if not name or name.startswith("/") or ":" in name.split("/")[0]:   # absoluta o "C:"
        return None
    if any(part == ".." for part in name.split("/")):
        return None
    if name.count("/") > limits.max_depth:
        return None
    target = (dest / name).resolve()
    try:
        target.relative_to(dest.resolve())      # DEBE quedar dentro del destino (anti Zip Slip)
    except ValueError:
        return None
    return target


def _is_nested(name: str) -> bool:
    return name.lower().endswith(_NESTED_EXT)


def _stream_copy(src, target: Path, declared: int, limits: ExtractLimits,
                 counters: dict) -> str | None:
    """Copia con enforcement de límites durante el streaming. Devuelve motivo de rechazo o None si ok."""
    target.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with open(target, "wb") as out:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            written += len(chunk)
            counters["total"] += len(chunk)
            if written > limits.max_file_bytes:
                out.close(); target.unlink(missing_ok=True)
                return f"archivo excede el máximo por archivo ({limits.max_file_bytes} B)"
            if counters["total"] > limits.max_total_bytes:
                out.close(); target.unlink(missing_ok=True)
                return f"total descomprimido excede el máximo ({limits.max_total_bytes} B) — posible bomba"
            out.write(chunk)
    return None


def safe_extract_zip(archive_path: str, dest: str, limits: ExtractLimits | None = None) -> ExtractResult:
    limits = limits or ExtractLimits()
    destp = Path(dest); destp.mkdir(parents=True, exist_ok=True)
    res = ExtractResult(ok=True)
    counters = {"total": 0}
    try:
        with zipfile.ZipFile(archive_path) as zf:
            infos = zf.infolist()
            if len(infos) > limits.max_files:
                return ExtractResult(False, f"demasiados archivos ({len(infos)} > {limits.max_files})")
            for info in infos:
                name = info.filename
                if name.endswith("/"):                      # directorio
                    tp = _safe_member_path(destp, name.rstrip("/"), limits)
                    if tp is None:
                        res.rejected.append(name); continue
                    tp.mkdir(parents=True, exist_ok=True); continue
                # symlink en zip: bit S_IFLNK en el modo unix (external_attr >> 16)
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    res.rejected.append(f"symlink: {name}"); continue
                if _is_nested(name):
                    res.nested_archives.append(name)         # se detecta, NO se extrae recursivo acá
                tp = _safe_member_path(destp, name, limits)
                if tp is None:
                    res.rejected.append(f"traversal/absoluta: {name}"); continue
                comp = max(1, info.compress_size)
                if info.file_size // comp > limits.max_ratio:
                    res.rejected.append(f"ratio de compresión sospechoso: {name}"); continue
                with zf.open(info, "r") as src:
                    why = _stream_copy(src, tp, info.file_size, limits, counters)
                if why:
                    return ExtractResult(False, why, files=res.files, total_bytes=counters["total"])
                res.files += 1
    except zipfile.BadZipFile:
        return ExtractResult(False, "ZIP inválido/corrupto")
    except Exception as e:  # noqa: BLE001
        return ExtractResult(False, f"error extrayendo ZIP: {e}")
    res.total_bytes = counters["total"]
    return res


def safe_extract_tar(archive_path: str, dest: str, limits: ExtractLimits | None = None) -> ExtractResult:
    limits = limits or ExtractLimits()
    destp = Path(dest); destp.mkdir(parents=True, exist_ok=True)
    res = ExtractResult(ok=True)
    counters = {"total": 0}
    try:
        with tarfile.open(archive_path, "r:*") as tf:
            members = tf.getmembers()
            if len(members) > limits.max_files:
                return ExtractResult(False, f"demasiados archivos ({len(members)} > {limits.max_files})")
            for m in members:
                if m.issym() or m.islnk():
                    res.rejected.append(f"link: {m.name}"); continue
                if m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                    res.rejected.append(f"archivo especial: {m.name}"); continue
                if m.isdir():
                    tp = _safe_member_path(destp, m.name, limits)
                    if tp is None:
                        res.rejected.append(m.name); continue
                    tp.mkdir(parents=True, exist_ok=True); continue
                if not m.isfile():
                    res.rejected.append(f"no-regular: {m.name}"); continue
                if _is_nested(m.name):
                    res.nested_archives.append(m.name)
                tp = _safe_member_path(destp, m.name, limits)
                if tp is None:
                    res.rejected.append(f"traversal/absoluta: {m.name}"); continue
                src = tf.extractfile(m)
                if src is None:
                    res.rejected.append(m.name); continue
                why = _stream_copy(src, tp, m.size, limits, counters)
                if why:
                    return ExtractResult(False, why, files=res.files, total_bytes=counters["total"])
                res.files += 1
    except tarfile.TarError:
        return ExtractResult(False, "TAR inválido/corrupto")
    except Exception as e:  # noqa: BLE001
        return ExtractResult(False, f"error extrayendo TAR: {e}")
    res.total_bytes = counters["total"]
    return res


def safe_extract(archive_path: str, dest: str, limits: ExtractLimits | None = None) -> ExtractResult:
    """Detecta el tipo por magic bytes y extrae de forma segura. NO confía en la extensión."""
    try:
        with open(archive_path, "rb") as f:
            head = f.read(8)
    except Exception as e:  # noqa: BLE001
        return ExtractResult(False, f"no pude leer el archivo: {e}")
    if head[:2] == b"PK":
        return safe_extract_zip(archive_path, dest, limits)
    if head[:2] == b"\x1f\x8b" or head[:6] == b"ustar\x00" or tarfile.is_tarfile(archive_path):
        return safe_extract_tar(archive_path, dest, limits)
    return ExtractResult(False, "formato de archivo no soportado (solo ZIP/TAR)")
