#!/usr/bin/env python3
"""
vector_store.py — local semantic vector index for the Knowledge Base (Phase 3 infra
upgrade + Phase 5 foundation).

Real neural embeddings via fastembed (ONNX, BAAI/bge-small-en-v1.5, 384-dim, NO torch),
with a dependency-free hashing fallback so it always works. Vectors + ids persist under
observability/kb/ as a tiny on-disk index; cosine KNN with numpy.

This is additive: KB search blends semantic similarity with the existing TF-IDF/keyword
ranking. If the index is missing or a backend can't load, callers fall back to TF-IDF —
no quality loss, only upside.

CLI:
  build              (re)build the index from observability/kb/kb.jsonl
  search -q TEXT [--k N]
  info               backend + index metadata

Importable: embed, build_index, load_index, search, info, backend, available.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

try:
    import numpy as np
except Exception:  # pragma: no cover
    np = None

REPO = Path(__file__).resolve().parents[1]
KBDIR = REPO / "observability" / "kb"
KB = KBDIR / "kb.jsonl"
VEC = KBDIR / "vectors.npy"
IDS = KBDIR / "vector_ids.json"
META = KBDIR / "vector_meta.json"

MODEL_NAME = "BAAI/bge-small-en-v1.5"
HASH_DIM = 384

_model = None
_fastembed_ok: bool | None = None


def _have_fastembed() -> bool:
    global _fastembed_ok
    if _fastembed_ok is None:
        try:
            import fastembed  # noqa: F401
            _fastembed_ok = True
        except Exception:
            _fastembed_ok = False
    return _fastembed_ok


def backend() -> str:
    if np is None:
        return "none"
    return "fastembed" if _have_fastembed() else "hashing"


def available() -> bool:
    return np is not None


def _get_model():
    global _model
    if _model is None:
        from fastembed import TextEmbedding
        _model = TextEmbedding(MODEL_NAME)
    return _model


_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


def _hash_embed(texts: list[str], dim: int = HASH_DIM):
    """Dependency-free fallback: hashed word + char-3gram bag, L2-normalized."""
    out = np.zeros((len(texts), dim), dtype=np.float32)
    for i, t in enumerate(texts):
        t = (t or "").lower()
        toks = _TOKEN_RE.findall(t)
        grams = [t[j:j + 3] for j in range(max(0, len(t) - 2))]
        for feat in toks + grams:
            h = int(hashlib.md5(feat.encode()).hexdigest(), 16)
            out[i, h % dim] += 1.0
    return out


def embed(texts: list[str]):
    """Return an (n, d) float32 L2-normalized matrix."""
    if np is None:
        raise RuntimeError("numpy no disponible")
    if not texts:
        return np.zeros((0, HASH_DIM), dtype=np.float32)
    if _have_fastembed():
        try:
            arr = np.array(list(_get_model().embed(texts)), dtype=np.float32)
        except Exception:
            arr = _hash_embed(texts)
    else:
        arr = _hash_embed(texts)
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return arr / norms


def build_index(ids: list[str], texts: list[str]) -> dict:
    if np is None:
        return {"ok": False, "error": "numpy no disponible"}
    KBDIR.mkdir(parents=True, exist_ok=True)
    mat = embed(texts)
    np.save(VEC, mat)
    IDS.write_text(json.dumps(ids, ensure_ascii=False), encoding="utf-8")
    meta = {"backend": backend(), "model": MODEL_NAME if _have_fastembed() else "hashing",
            "dim": int(mat.shape[1]) if mat.size else HASH_DIM, "count": len(ids)}
    META.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, **meta}


def load_index():
    if np is None or not VEC.exists() or not IDS.exists():
        return None, None
    try:
        mat = np.load(VEC)
        ids = json.loads(IDS.read_text(encoding="utf-8"))
        return ids, mat
    except Exception:
        return None, None


def search(query: str, top_k: int = 10) -> list[tuple[str, float]]:
    ids, mat = load_index()
    if ids is None or mat is None or mat.size == 0:
        return []
    q = embed([query])
    if q.size == 0:
        return []
    sims = mat @ q[0]
    order = sims.argsort()[::-1][:top_k]
    return [(ids[i], float(sims[i])) for i in order]


def info() -> dict:
    meta = {}
    if META.exists():
        try:
            meta = json.loads(META.read_text(encoding="utf-8"))
        except Exception:
            meta = {}
    return {"ok": True, "backend": backend(), "numpy": np is not None,
            "fastembed": _have_fastembed(), "indexed": VEC.exists(), **meta}


# --- build helper that reads the KB directly (standalone CLI use) -----------
def _kb_texts():
    ids, texts = [], []
    if not KB.exists():
        return ids, texts
    for line in KB.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        eid = e.get("id")
        if not eid:
            continue
        txt = e.get("_search") or " ".join(str(e.get(k, "")) for k in
              ("title", "summary", "classLine", "asset"))
        ids.append(eid)
        texts.append(txt)
    return ids, texts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vector_store.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("info")
    s = sub.add_parser("search"); s.add_argument("-q", "--query", required=True); s.add_argument("--k", type=int, default=10)
    args = ap.parse_args(argv)

    if args.cmd == "info":
        print(json.dumps(info(), ensure_ascii=False)); return 0
    if args.cmd == "build":
        ids, texts = _kb_texts()
        print(json.dumps(build_index(ids, texts), ensure_ascii=False)); return 0
    if args.cmd == "search":
        print(json.dumps({"ok": True, "backend": backend(),
                          "results": [{"id": i, "score": round(s, 4)} for i, s in search(args.query, args.k)]},
                         ensure_ascii=False)); return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
