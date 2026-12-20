"""vmemory.py — Memoria vectorizada (recall semantico) para findings, herramientas y patrones.

Reutiliza el wrapper fastembed ya probado (memory/vector_store.embed) con fallback a hashing.
Indice on-disk append-only: vectors.npy alineado con items.jsonl. Sirve para que la IA recuerde
"ya vi algo parecido" sin recargar todo el historial en contexto (ahorra tokens).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    import numpy as np
except Exception:  # pragma: no cover
    np = None

from memory import vector_store  # embed(), backend()

ROOT = Path(__file__).resolve().parents[1]
IDX = ROOT / "memory" / "index"
VEC = IDX / "vectors.npy"
ITEMS = IDX / "items.jsonl"


def available() -> bool:
    return np is not None


def _load():
    if np is None or not VEC.exists() or not ITEMS.exists():
        return None, []
    try:
        mat = np.load(VEC)
        items = [json.loads(l) for l in ITEMS.read_text(encoding="utf-8").splitlines() if l.strip()]
        if mat.shape[0] != len(items):
            return None, []
        return mat, items
    except Exception:
        return None, []


def add(item_id: str, kind: str, text: str, meta: dict[str, Any] | None = None) -> bool:
    """Agrega un item al indice (append)."""
    if np is None or not (text or "").strip():
        return False
    IDX.mkdir(parents=True, exist_ok=True)
    v = vector_store.embed([text])  # (1, d) normalizado
    mat, items = _load()
    if mat is None:
        mat = v
    else:
        if mat.shape[1] != v.shape[1]:
            mat, items = v, []          # cambio de backend: reindex desde cero
        else:
            mat = np.vstack([mat, v])
    items.append({"id": item_id, "kind": kind, "text": text[:500], "meta": meta or {}})
    np.save(VEC, mat)
    with ITEMS.open("w", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    return True


# kinds que están AISLADOS por engagement (no se comparten entre RoE distintos).
# Los demás (tool, vuln, pattern) son arsenal/conocimiento compartido.
_SCOPED_KINDS = {"finding", "recon"}


def remove(item_id: str) -> bool:
    """Saca un item del índice (para retractar un finding falso). Reescribe el índice sin esa fila."""
    if np is None:
        return False
    mat, items = _load()
    if mat is None or not items:
        return False
    idx = next((i for i, it in enumerate(items) if it.get("id") == item_id), None)
    if idx is None:
        return False
    keep = [i for i in range(len(items)) if i != idx]
    mat = mat[keep] if keep else np.zeros((0, mat.shape[1]), dtype=np.float32)
    items = [items[i] for i in keep]
    np.save(VEC, mat)
    with ITEMS.open("w", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    return True


def search(query: str, k: int = 5, kind: str | None = None,
          engagement: str | None = None) -> list[dict[str, Any]]:
    """Devuelve los k items mas parecidos. filtra por 'kind' (opcional) y, si se da 'engagement',
    AISLA los kinds sensibles (finding/recon): solo devuelve los de ESE engagement."""
    mat, items = _load()
    if mat is None or not items:
        return []
    q = vector_store.embed([query])
    if q.size == 0:
        return []
    sims = mat @ q[0]
    order = sims.argsort()[::-1]
    out: list[dict[str, Any]] = []
    for i in order:
        it = items[int(i)]
        if kind and it.get("kind") != kind:
            continue
        if engagement and it.get("kind") in _SCOPED_KINDS \
                and (it.get("meta") or {}).get("engagement") != engagement:
            continue          # aislamiento: no filtres findings/recon de OTRO engagement
        out.append({**it, "score": round(float(sims[int(i)]), 4)})
        if len(out) >= k:
            break
    return out


def info() -> dict[str, Any]:
    mat, items = _load()
    return {"backend": vector_store.backend(), "count": len(items),
            "dim": int(mat.shape[1]) if mat is not None else 0}
