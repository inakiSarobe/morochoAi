"""store.py — Persistencia del grafo de ataque (2 tablas en redteamai.db). Aislado por engagement.

nid canónico = "<tipo>:<clave>"  (ej: "endpoint:/api/orders/{id}", "token:reset-abc", "role:admin").
"""
from __future__ import annotations

import json
import time
from collections import deque
from typing import Any, Optional

from memory.store import _conn   # MISMA DB + pragmas (DELETE journal, synchronous FULL, busy_timeout)

# tipos/relaciones SUGERIDOS (no obligatorios: se acepta cualquier string, pero estos guían al motor)
NODE_TYPES = ["host", "subdomain", "service", "endpoint", "param", "credential", "token", "secret",
              "cookie", "key", "user", "role", "tenant", "finding", "asset", "file"]
RELATIONS = ["belongs_to", "exposes", "leaks", "authenticates_as", "grants", "reaches", "pivots_to",
             "enables", "hosts", "uses", "chains_to", "contains"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  nid   TEXT NOT NULL,
  ntype TEXT NOT NULL,
  nkey  TEXT NOT NULL,
  label TEXT DEFAULT '',
  data  TEXT DEFAULT '',
  ts    REAL,
  UNIQUE(engagement, nid)
);
CREATE INDEX IF NOT EXISTS ix_gn_eng ON graph_nodes(engagement);
CREATE TABLE IF NOT EXISTS graph_edges(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  relation TEXT NOT NULL,
  evidence TEXT DEFAULT '',
  ts REAL,
  UNIQUE(engagement, src, relation, dst)
);
CREATE INDEX IF NOT EXISTS ix_ge_eng ON graph_edges(engagement, src);
"""

_INITED = False


def _init() -> None:
    global _INITED
    if _INITED:
        return
    with _conn() as c:
        c.executescript(_SCHEMA)
    _INITED = True


def _canon(ref: str) -> tuple[str, str, str]:
    """'type:key' -> (nid, type, key). Si no trae ':', se asume type='asset'."""
    ref = (ref or "").strip()
    if ":" in ref:
        t, _, k = ref.partition(":")
        t = (t or "asset").strip().lower() or "asset"
        k = k.strip()
    else:
        t, k = "asset", ref
    if not k:
        k = "?"
    return f"{t}:{k}", t, k


def add_node(engagement: str, ref: str, label: str = "", data: Optional[dict] = None) -> str:
    """Crea/actualiza un nodo. `ref` = 'type:key'. Devuelve el nid canónico."""
    _init()
    nid, ntype, nkey = _canon(ref)
    with _conn() as c:
        c.execute("""INSERT INTO graph_nodes(engagement,nid,ntype,nkey,label,data,ts)
                     VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(engagement,nid) DO UPDATE SET
                       label=CASE WHEN excluded.label!='' THEN excluded.label ELSE graph_nodes.label END,
                       data =CASE WHEN excluded.data !='' THEN excluded.data  ELSE graph_nodes.data  END""",
                  (engagement, nid, ntype, nkey, label or "",
                   json.dumps(data, ensure_ascii=False) if data else "", time.time()))
    return nid


def link(engagement: str, src: str, relation: str, dst: str, evidence: str = "") -> dict:
    """Crea la relación src --relation--> dst (y los nodos si faltan). Devuelve {src,relation,dst}."""
    _init()
    s = add_node(engagement, src)
    d = add_node(engagement, dst)
    rel = (relation or "reaches").strip().lower().replace(" ", "_")
    with _conn() as c:
        c.execute("""INSERT INTO graph_edges(engagement,src,dst,relation,evidence,ts)
                     VALUES(?,?,?,?,?,?)
                     ON CONFLICT(engagement,src,relation,dst) DO UPDATE SET
                       evidence=CASE WHEN excluded.evidence!='' THEN excluded.evidence ELSE graph_edges.evidence END""",
                  (engagement, s, d, rel, (evidence or "")[:1000], time.time()))
    return {"src": s, "relation": rel, "dst": d}


def neighbors(engagement: str, nid: str) -> list[dict]:
    _init()
    with _conn() as c:
        rows = c.execute("SELECT dst,relation,evidence FROM graph_edges WHERE engagement=? AND src=?",
                         (engagement, nid)).fetchall()
    return [{"dst": r["dst"], "relation": r["relation"], "evidence": r["evidence"]} for r in rows]


def _adj(engagement: str) -> dict[str, list[tuple[str, str]]]:
    with _conn() as c:
        rows = c.execute("SELECT src,dst,relation FROM graph_edges WHERE engagement=?",
                         (engagement,)).fetchall()
    adj: dict[str, list[tuple[str, str]]] = {}
    for r in rows:
        adj.setdefault(r["src"], []).append((r["dst"], r["relation"]))
    return adj


def paths(engagement: str, source: str = "", target: str = "role:admin",
          max_depth: int = 8, max_paths: int = 10) -> list[list[dict]]:
    """Caminos (cadenas de ataque) desde `source` hasta `target` por BFS sobre las aristas.
    - source vacío  → busca desde CUALQUIER nodo (útil: '¿algo llega a admin?').
    - target puede ser un nid exacto ('role:admin') o solo un tipo ('role') → cualquier nodo de ese tipo.
    Cada camino = lista de pasos {node, relation}. El primer paso trae relation=''."""
    _init()
    adj = _adj(engagement)
    tnid, ttype, tkey = _canon(target) if ":" in target else (None, target.strip().lower(), None)
    type_only = ":" not in (target or "")

    def is_target(nid: str) -> bool:
        if type_only:
            return nid.split(":", 1)[0] == ttype
        return nid == tnid

    with _conn() as c:
        all_nodes = [r["nid"] for r in c.execute("SELECT nid FROM graph_nodes WHERE engagement=?",
                                                 (engagement,)).fetchall()]
    sources = [source and _canon(source)[0] or None] if source else all_nodes
    sources = [s for s in sources if s]
    found: list[list[dict]] = []
    for start in sources:
        if len(found) >= max_paths:
            break
        # BFS guardando el camino; evita ciclos por rama
        q = deque([[(start, "")]])
        while q and len(found) < max_paths:
            path = q.popleft()
            cur = path[-1][0]
            if is_target(cur) and len(path) > 1:
                found.append([{"node": n, "relation": r} for n, r in path])
                continue
            if len(path) > max_depth:
                continue
            visited = {n for n, _ in path}
            for dst, rel in adj.get(cur, []):
                if dst not in visited:
                    q.append(path + [(dst, rel)])
    # dedup por firma
    seen, uniq = set(), []
    for p in found:
        sig = "→".join(f"{s['relation']}:{s['node']}" for s in p)
        if sig not in seen:
            seen.add(sig)
            uniq.append(p)
    return uniq[:max_paths]


def graph(engagement: str) -> dict:
    """Exporta el grafo del engagement: {nodes:[...], edges:[...]}."""
    _init()
    with _conn() as c:
        nodes = [dict(r) for r in c.execute(
            "SELECT nid,ntype,nkey,label FROM graph_nodes WHERE engagement=? ORDER BY id", (engagement,))]
        edges = [dict(r) for r in c.execute(
            "SELECT src,dst,relation,evidence FROM graph_edges WHERE engagement=? ORDER BY id", (engagement,))]
    return {"nodes": nodes, "edges": edges}


def summary(engagement: str) -> dict:
    g = graph(engagement)
    by_type: dict[str, int] = {}
    for n in g["nodes"]:
        by_type[n["ntype"]] = by_type.get(n["ntype"], 0) + 1
    # cadenas hacia objetivos de alto valor
    chains = []
    for tgt in ("role:admin", "role", "token", "credential"):
        for p in paths(engagement, target=tgt, max_paths=5):
            chains.append(p)
        if chains:
            break
    return {"nodes": len(g["nodes"]), "edges": len(g["edges"]), "by_type": by_type,
            "chains": chains[:5]}
