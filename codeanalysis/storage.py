"""storage.py — Layout de almacenamiento del scope `code`, AISLADO por tenant y path-safe.

Estructura (bajo data/code/):
    data/code/<tenant>/<project>/<job>/quarantine/   ← copia cruda del código (NO se ejecuta)
    data/code/<tenant>/<project>/<job>/artifacts/     ← SBOM, findings, telemetría sanitizada
    data/code/<tenant>/<project>/<job>/reports/       ← reporte final

Reglas: los identificadores se SANEAN (solo [a-z0-9_-], sin '..', tope de largo). Los paths JAMÁS se
construyen desde nombres de usuario/repo/archivo crudos. Toda ruta se verifica que quede dentro del árbol
del tenant (anti path traversal / cross-tenant). Ver también security/paths.py (mismo principio).
"""
from __future__ import annotations

import re
import secrets as _secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "data" / "code"
_ID_RE = re.compile(r"[^a-z0-9_-]")


def safe_id(value: str, fallback: str = "x") -> str:
    """Sanea un identificador: minúsculas, solo [a-z0-9_-], sin '..', tope 64. Nunca vacío."""
    v = _ID_RE.sub("-", (value or "").strip().lower())
    v = re.sub(r"-+", "-", v).strip("-.")
    return (v or fallback)[:64]


def tenant_id_from_uid(uid: int) -> str:
    return f"u{int(uid)}"


def new_project_id() -> str:
    return "p" + _secrets.token_hex(8)


def new_job_id() -> str:
    return "j" + _secrets.token_hex(8)


def job_root(tenant: str, project: str, job: str) -> Path:
    return BASE / safe_id(tenant) / safe_id(project) / safe_id(job)


def _sub(tenant: str, project: str, job: str, name: str, create: bool) -> Path:
    d = job_root(tenant, project, job) / name
    if create:
        d.mkdir(parents=True, exist_ok=True)
    return d


def quarantine_dir(tenant, project, job, create=False) -> Path:
    return _sub(tenant, project, job, "quarantine", create)


def artifacts_dir(tenant, project, job, create=False) -> Path:
    return _sub(tenant, project, job, "artifacts", create)


def reports_dir(tenant, project, job, create=False) -> Path:
    return _sub(tenant, project, job, "reports", create)


def within_tenant(path: str, tenant: str) -> bool:
    """True si `path` (resuelto) queda dentro del árbol del tenant (anti cross-tenant / traversal)."""
    try:
        p = Path(path).resolve()
        base = (BASE / safe_id(tenant)).resolve()
        return p == base or base in p.parents
    except Exception:
        return False
