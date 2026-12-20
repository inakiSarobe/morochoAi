"""policy.py — Policy Engine (Fase 2): decisiones por tenant + field-level policy.

Requisito 2: una operación puede resolverse en 5 verbos →
    ALLOW · DENY · ALLOW_AND_SANITIZE · ALLOW_WITH_SYNTHETIC_DATA · REQUIRE_APPROVAL
Requisito 9: reglas por CAMPO y por CATEGORÍA, configurables POR TENANT.

Config: defaults built-in (espejo de classify.DEFAULT_ACTIONS) + override OPCIONAL en `data/data_policy.json`
(editable en runtime, vive en el volumen). Sin archivo → defaults seguros (fail-closed: categoría desconocida
→ redact). El tenant sale del prefijo `u{id}-` del engagement (server-side, nunca del cliente).
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from security import classify

ROOT = Path(__file__).resolve().parents[1]
_OVERRIDE_FILE = ROOT / "data" / "data_policy.json"
_UID_RE = re.compile(r"^(u\d+)-")

# verbos
ALLOW = "ALLOW"
DENY = "DENY"
ALLOW_AND_SANITIZE = "ALLOW_AND_SANITIZE"
ALLOW_WITH_SYNTHETIC_DATA = "ALLOW_WITH_SYNTHETIC_DATA"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

# default built-in (categoría→acción = classify.DEFAULT_ACTIONS; + política de decisión)
_BUILTIN_DEFAULT: dict[str, Any] = {
    "category_actions": dict(classify.DEFAULT_ACTIONS),
    "field_actions": {},                                     # por NOMBRE de campo (minúsculas): {"email":"synthetic"}
    "deny_categories": [],                                   # categorías cuya presencia DENIEGA la operación
    "require_approval_categories": ["PRIVATE_KEY", "HEALTH", "FINANCIAL"],
    "max_records_without_approval": 5000,                    # > esto → REQUIRE_APPROVAL (minimización/riesgo)
    "on_unknown_category": "redact",                         # fail-closed
}

_lock = threading.Lock()
_cache: dict[str, Any] = {"mtime": None, "cfg": None, "eff": {}}


def _load_override() -> dict[str, Any]:
    try:
        if _OVERRIDE_FILE.exists():
            return json.loads(_OVERRIDE_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _config() -> dict[str, Any]:
    """Config completa (default + override), cacheada por mtime del archivo de override."""
    try:
        mtime = _OVERRIDE_FILE.stat().st_mtime if _OVERRIDE_FILE.exists() else 0
    except Exception:
        mtime = 0
    with _lock:
        if _cache["cfg"] is not None and _cache["mtime"] == mtime:
            return _cache["cfg"]
        ov = _load_override()
        cfg = {"default": _merge(_BUILTIN_DEFAULT, ov.get("default") or {}),
               "tenants": ov.get("tenants") or {}}
        _cache.update({"mtime": mtime, "cfg": cfg, "eff": {}})
        return cfg


def _merge(base: dict, over: dict) -> dict:
    """Merge superficial con dicts anidados de 1 nivel (category_actions/field_actions)."""
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = {**out[k], **v}
        else:
            out[k] = v
    return out


ACTIONS = ["allow", "synthetic", "tokenize", "redact"]
CATEGORIES = sorted(set(classify.DEFAULT_ACTIONS) | set(classify.SECRET_CATEGORIES))


def catalog() -> dict[str, Any]:
    """Categorías y acciones válidas (para la UI admin)."""
    return {"categories": CATEGORIES, "actions": ACTIONS,
            "secret_categories": sorted(classify.SECRET_CATEGORIES)}


def raw() -> dict[str, Any]:
    """Contenido crudo del archivo de override (lo que edita la UI). {} si no hay archivo."""
    return _load_override()


def effective_default() -> dict[str, Any]:
    """Política por defecto EFECTIVA (built-in + override 'default') — para prellenar la UI."""
    return _config()["default"]


def _validate(cfg: dict[str, Any]) -> None:
    """Valida estructura y valores ANTES de guardar. Lanza ValueError con un motivo claro."""
    if not isinstance(cfg, dict):
        raise ValueError("config debe ser un objeto")
    acts = set(ACTIONS)
    cats = set(CATEGORIES)

    def _check_block(block: dict, where: str) -> None:
        if not isinstance(block, dict):
            raise ValueError(f"{where} debe ser un objeto")
        ca = block.get("category_actions") or {}
        for k, v in ca.items():
            if k not in cats:
                raise ValueError(f"{where}: categoría desconocida '{k}'")
            if v not in acts:
                raise ValueError(f"{where}: acción inválida '{v}' (usá {', '.join(ACTIONS)})")
        fa = block.get("field_actions") or {}
        for k, v in fa.items():
            if v not in acts:
                raise ValueError(f"{where}: acción inválida '{v}' para el campo '{k}'")
        for lst in ("deny_categories", "require_approval_categories"):
            for c in (block.get(lst) or []):
                if c not in cats:
                    raise ValueError(f"{where}.{lst}: categoría desconocida '{c}'")
        mr = block.get("max_records_without_approval")
        if mr is not None and (not isinstance(mr, int) or mr < 0):
            raise ValueError(f"{where}.max_records_without_approval debe ser un entero >= 0")

    _check_block(cfg.get("default") or {}, "default")
    tenants = cfg.get("tenants") or {}
    if not isinstance(tenants, dict):
        raise ValueError("tenants debe ser un objeto")
    for t, block in tenants.items():
        if not re.match(r"^u\d+$", t):
            raise ValueError(f"tenant '{t}' inválido (debe ser 'u<id>')")
        _check_block(block or {}, f"tenants.{t}")


def save(cfg: dict[str, Any]) -> None:
    """Valida y persiste `data/data_policy.json`. Invalida el cache."""
    _validate(cfg)
    _OVERRIDE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _OVERRIDE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(_OVERRIDE_FILE)                         # escritura atómica
    with _lock:
        _cache.update({"mtime": None, "cfg": None, "eff": {}})


def tenant_of(engagement: str) -> str:
    m = _UID_RE.match(engagement or "")
    return m.group(1) if m else "default"


def effective(engagement: str) -> dict[str, Any]:
    """Política efectiva del tenant = default + overrides del tenant. Cacheada."""
    cfg = _config()
    t = tenant_of(engagement)
    with _lock:
        eff = _cache["eff"].get(t)
        if eff is not None:
            return eff
        eff = _merge(cfg["default"], (cfg["tenants"].get(t) or {}))
        _cache["eff"][t] = eff
        return eff


def resolve(engagement: str, field_name: str | None, category: str) -> str:
    """Acción para (campo, categoría) según el tenant. field_actions (por nombre de campo) tiene prioridad."""
    eff = effective(engagement)
    if field_name:
        fa = eff.get("field_actions") or {}
        act = fa.get(str(field_name).strip().lower())
        if act:
            return act
    ca = eff.get("category_actions") or {}
    return ca.get(category, eff.get("on_unknown_category", "redact"))


def decide(engagement: str, categories: list[str] | set[str], records: int = 0,
           tool: str = "", operation: str = "read") -> dict[str, Any]:
    """Verbo para una operación, dadas las categorías presentes y la cantidad de registros (Requisito 2).
    Determinístico. No lo decide el modelo."""
    eff = effective(engagement)
    cats = set(categories or [])
    deny = set(eff.get("deny_categories") or [])
    appr = set(eff.get("require_approval_categories") or [])
    hit_deny = sorted(cats & deny)
    if hit_deny:
        return {"verb": DENY, "reason": f"categoría(s) denegada(s): {', '.join(hit_deny)}", "categories": sorted(cats)}
    if records and records > int(eff.get("max_records_without_approval", 5000)):
        return {"verb": REQUIRE_APPROVAL, "reason": f"{records} registros (> tope sin aprobación)", "categories": sorted(cats)}
    hit_appr = sorted(cats & appr)
    if hit_appr:
        return {"verb": REQUIRE_APPROVAL, "reason": f"categoría(s) sensibles: {', '.join(hit_appr)}", "categories": sorted(cats)}
    sensitive = cats - {"ROLE", "STATUS"}
    if not sensitive:
        return {"verb": ALLOW, "reason": "sin datos sensibles", "categories": sorted(cats)}
    # si TODO lo sensible se resuelve como sintético → ALLOW_WITH_SYNTHETIC_DATA; si no, ALLOW_AND_SANITIZE
    actions = {resolve(engagement, None, c) for c in sensitive}
    if actions and actions <= {"synthetic", "allow"}:
        return {"verb": ALLOW_WITH_SYNTHETIC_DATA, "reason": "datos sustituibles por sintéticos", "categories": sorted(cats)}
    return {"verb": ALLOW_AND_SANITIZE, "reason": "sanitizar antes de exponer", "categories": sorted(cats)}
