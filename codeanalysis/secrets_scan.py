"""secrets_scan.py — Detección de secretos en el árbol de código, REUSANDO security.classify/firewall.

Antes de que la IA vea NADA del repo, se escanean los secretos (API keys, JWT, private keys, .env,
passwords/tokens hardcodeados, connection strings, cloud creds). Cada secreto:
  1) se registra como FINDING (archivo + línea + categoría + severidad),
  2) con evidencia REDACTADA (la línea con el valor reemplazado por [REDACTED:cat]) — NUNCA el valor real.
La IA recibe el finding para poder reportar el problema sin recibir el secreto (mismo principio del firewall).
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from security import classify   # noqa: E402  (reuso de los patrones de secreto/PII)

# asignaciones de secreto CON o SIN comillas (el KV compartido de classify no cubre `key = 'valor'`)
_QUOTED_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key|client[_-]?secret|"
    r"private[_-]?key|auth[_-]?token|db[_-]?pass\w*)\b(\s*[:=]\s*)(['\"])([^'\"\n]{3,})\3")

_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".tox"}
_MAX_FILE = 2 * 1024 * 1024
_SEVERITY = {
    "PRIVATE_KEY": "critical", "AWS_KEY": "critical", "CONNECTION_STRING": "high",
    "JWT": "high", "BEARER": "high", "SECRET": "high", "API_KEY": "high",
    "PASSWORD": "high", "PASSWORD_HASH": "medium",
}


@dataclass
class SecretFinding:
    file: str
    line: int
    category: str
    severity: str
    redacted: str            # línea redactada (SIN el valor real)


@dataclass
class SecretScanResult:
    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0
    env_files: list[str] = field(default_factory=list)


def _redact_line(line: str) -> tuple[list[str], str]:
    """Devuelve (categorías detectadas, línea redactada). Reusa los patrones de classify."""
    cats: list[str] = []
    out = line
    out, n = _QUOTED_SECRET.subn(r"\1\2\3[REDACTED:secret]\3", out)   # key='valor' / key: "valor"
    if n:
        cats.append("SECRET")
    for rx, repl, cat in classify.KV_PATTERNS:
        out, n = rx.subn(repl, out)
        if n:
            cats.append(cat)
    for rx, cat in classify.VALUE_PATTERNS:
        if cat in ("EMAIL", "PHONE", "GOVERNMENT_ID"):
            continue                       # acá buscamos SECRETOS, no PII (la PII va por el firewall aparte)
        def _r(m, _c=cat):
            cats.append(_c)
            return f"[REDACTED:{_c.lower()}]"
        out = rx.sub(_r, out)
    return cats, out


def _is_text(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(512)
        return b"\x00" not in head
    except Exception:
        return False


def scan_tree(root: str, max_findings: int = 5000) -> SecretScanResult:
    rootp = Path(root).resolve()
    res = SecretScanResult()
    if not rootp.is_dir():
        return res
    for dirpath, dirnames, filenames in __import__("os").walk(rootp, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for nm in filenames:
            full = Path(dirpath) / nm
            rel = str(full.relative_to(rootp))
            try:
                if full.is_symlink() or full.stat().st_size > _MAX_FILE:
                    continue
            except OSError:
                continue
            if nm == ".env" or nm.startswith(".env."):
                res.env_files.append(rel)
            if not _is_text(full):
                continue
            res.files_scanned += 1
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) > 4000:
                    line = line[:4000]
                cats, redacted = _redact_line(line)
                for cat in dict.fromkeys(cats):           # dedup por categoría por línea
                    res.findings.append(SecretFinding(
                        file=rel, line=i, category=cat,
                        severity=_SEVERITY.get(cat, "medium"), redacted=redacted.strip()[:300]))
                    if len(res.findings) >= max_findings:
                        return res
    return res
