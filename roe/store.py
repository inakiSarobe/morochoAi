"""store.py — Persistencia de las RoE por engagement (JSON en data/roe/)."""
from __future__ import annotations

import json
from pathlib import Path

from .model import RoE, load_roe, roe_from_dict, default_roe

ROOT = Path(__file__).resolve().parents[1]
ROE_DIR = ROOT / "data" / "roe"


def _safe(name: str) -> str:
    keep = "-_.abcdefghijklmnopqrstuvwxyz0123456789"
    n = (name or "default").strip().lower().replace(" ", "-")
    return "".join(ch for ch in n if ch in keep) or "default"


def _path(engagement: str) -> Path:
    ROE_DIR.mkdir(parents=True, exist_ok=True)
    return ROE_DIR / f"{_safe(engagement)}.json"


def save(roe: RoE) -> Path:
    p = _path(roe.engagement)
    p.write_text(json.dumps(roe.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def get(engagement: str) -> RoE:
    return load_roe(_path(engagement))


def get_or_default(engagement: str = "default") -> RoE:
    p = _path(engagement)
    if not p.exists():
        r = default_roe()
        r.engagement = engagement
        save(r)
        return r
    return load_roe(p)


def save_dict(d: dict) -> RoE:
    roe = roe_from_dict(d)
    save(roe)
    return roe


def exists(engagement: str) -> bool:
    return _path(engagement).exists()


def delete(engagement: str) -> None:
    try:
        _path(engagement).unlink(missing_ok=True)
    except Exception:
        pass


def list_engagements() -> list[str]:
    if not ROE_DIR.exists():
        return []
    return sorted(p.stem for p in ROE_DIR.glob("*.json"))
