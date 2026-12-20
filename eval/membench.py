"""membench.py — Memory Bench & Audit: mide y audita TODO el sistema de memoria de RedTeamAI.

Dos cosas:
  1) audit()      — inventario read-only de CADA capa de memoria (no muta nada):
                    · vectorial: vmemory (recall semántico) + KB fastembed (vector_store).
                    · SQLite: findings, turns, summary/digest, recon, cache, tools, patterns, vulndb, iolog.
                    · aislamiento multi-tenant (prefijos u{id}-) y salud.
  2) benchmark()  — experimento CONTROLADO de memoria selectiva, olvido y fuga:
                    recall selectivo/simétrico, señuelos, consulta ambigua, contaminación a escala,
                    olvido (memoria negativa), olvido por similitud, fuga indirecta, aislamiento por tenant.
                    Métricas: Recall@K, Precision@K, MRR, False Memory Rate, MLR (leakage), FML (fuga
                    prohibida), Forget Accuracy, contaminación cross-topic, reducción de tokens, latencia.
                    3 NIVELES: retriever (qué recupera), prompt (qué se le manda al LLM), LLM (qué responde).

FIDELIDAD Y SEGURIDAD: el retriever del benchmark usa el MISMO embedder de producción
(`vector_store.embed`, fastembed/hashing) y REPLICA EXACTA la lógica de `vmemory.search` (coseno mat@q,
top-k desc, filtro por kind + aislamiento por engagement de _SCOPED_KINDS). Corre en un índice EN MEMORIA
→ mide la calidad real del retriever sin tocar el índice on-disk (sin contaminación ni carreras).
El nivel LLM usa Ollama local (NO Claude: safeguard + costo).
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

try:
    import numpy as np
except Exception:  # pragma: no cover
    np = None

from memory import store as mem_store, vmemory, vector_store

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "redteamai.db"


# ============================================================ AUDIT (read-only)
def _dir_size(p: Path) -> int:
    try:
        return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
    except Exception:
        return 0


def _table_count(c, table: str) -> int:
    try:
        return int(c.execute(f"SELECT COUNT(*) n FROM {table}").fetchone()["n"])
    except Exception:
        return -1


def _tenant_of(engagement: str) -> str:
    m = re.match(r"^(u\d+)-", engagement or "")
    return m.group(1) if m else "(legacy/sin-scope)"


def audit() -> dict[str, Any]:
    """Inventario y salud de TODAS las capas de memoria. No muta nada."""
    out: dict[str, Any] = {"health": []}
    warn = out["health"].append

    # ---- capa vectorial 1: vmemory (recall semántico) ----
    vinfo = {"backend": "n/a", "count": 0, "dim": 0}
    by_kind: dict[str, int] = {}
    veng: dict[str, int] = {}
    scoped_total = scoped_with_eng = 0
    try:
        vinfo = vmemory.info()
        if vmemory.ITEMS.exists():
            for line in vmemory.ITEMS.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                it = json.loads(line)
                k = it.get("kind") or "?"
                by_kind[k] = by_kind.get(k, 0) + 1
                eng = (it.get("meta") or {}).get("engagement")
                if k in vmemory._SCOPED_KINDS:
                    scoped_total += 1
                    if eng:
                        scoped_with_eng += 1
                        veng[_tenant_of(eng)] = veng.get(_tenant_of(eng), 0) + 1
    except Exception as e:  # noqa: BLE001
        warn(f"vmemory: no se pudo leer ({e})")
    if vinfo.get("backend") == "hashing":
        warn("vmemory usa el fallback 'hashing' (fastembed no cargó): recall semántico degradado.")
    if scoped_total and scoped_with_eng < scoped_total:
        warn(f"aislamiento vmemory: {scoped_total-scoped_with_eng}/{scoped_total} items scoped "
             f"(finding/recon) SIN engagement en meta → podrían filtrarse entre tenants.")
    out["vector_recall"] = {**vinfo, "by_kind": by_kind, "scoped_items": scoped_total,
                            "scoped_with_engagement": scoped_with_eng, "by_tenant": veng}

    # ---- capa vectorial 2: KB semántico ----
    # El KB semántico EN USO es vmemory (lo consume kb_search). El índice `vector_store`
    # (observability/kb) es legacy: su carpeta es READ-ONLY en el contenedor y nadie lo consulta.
    # Lo que importa es que el CONOCIMIENTO COMPARTIDO (patterns/vulndb/tools) esté en el índice activo.
    shared_kinds = {k: v for k, v in by_kind.items() if k in ("pattern", "vuln", "tool")}
    out["kb_semantic"] = {
        "active_index": "vmemory", "shared_knowledge_items": sum(shared_kinds.values()),
        "by_kind": shared_kinds,
        "legacy_vector_store": {"path": "observability/kb", "status": "read-only / no usado",
                                "indexed": bool((vector_store.info() or {}).get("indexed"))},
    }
    try:
        with mem_store._conn() as c:
            n_pat = _table_count(c, "patterns")
            n_vuln = _table_count(c, "vulndb")
        missing = max(0, (n_pat if n_pat > 0 else 0) - shared_kinds.get("pattern", 0)) + \
                  max(0, (n_vuln if n_vuln > 0 else 0) - shared_kinds.get("vuln", 0))
        if missing:
            warn(f"Conocimiento compartido SIN indexar en vmemory: ~{missing} patterns/vulndb no están en "
                 "el índice semántico → kb_search no los puede recuperar. Corré «Reparar».")
    except Exception:
        pass

    # ---- capa SQLite (transaccional/episódica) ----
    sq: dict[str, Any] = {}
    scoped_tables = ("findings", "turns", "summary", "recon", "cache", "jobs")
    shared_tables = ("tools", "patterns", "vulndb", "iolog")
    try:
        with mem_store._conn() as c:
            for t in scoped_tables + shared_tables:
                sq[t] = _table_count(c, t)
            # desglose por tenant de las tablas con engagement
            by_tenant: dict[str, dict[str, int]] = {}
            legacy = 0
            for t in scoped_tables:
                try:
                    for r in c.execute(f"SELECT engagement, COUNT(*) n FROM {t} GROUP BY engagement"):
                        ten = _tenant_of(r["engagement"])
                        by_tenant.setdefault(ten, {})[t] = by_tenant.setdefault(ten, {}).get(t, 0) + r["n"]
                        if ten == "(legacy/sin-scope)":
                            legacy += r["n"]
                except Exception:
                    pass
            sq["by_tenant"] = by_tenant
            sq["legacy_unscoped_rows"] = legacy
    except Exception as e:  # noqa: BLE001
        warn(f"SQLite: no se pudo leer ({e})")
    if sq.get("legacy_unscoped_rows"):
        warn(f"SQLite: {sq['legacy_unscoped_rows']} filas con engagement SIN prefijo u{{id}}- "
             "(memoria previa a multi-tenant): revisá que no crucen tenants.")
    out["sqlite"] = sq

    # ---- disco ----
    out["disk"] = {
        "db_bytes": DB.stat().st_size if DB.exists() else 0,
        "vmemory_index_bytes": _dir_size(vmemory.IDX),
        "kb_dir_bytes": _dir_size(vector_store.KBDIR),
    }
    out["embedder"] = {"backend": vector_store.backend(),
                       "model": vector_store.MODEL_NAME if vector_store.backend() == "fastembed" else "hashing",
                       "dim": vector_store.HASH_DIM}
    if not out["health"]:
        out["health"].append("Sin advertencias: todas las capas OK.")
    return out


# ============================================================ REPAIR (corrige lo que la auditoría marca)
def repair() -> dict[str, Any]:
    """Corrige los hallazgos de la auditoría, idempotente y seguro:
      A) rellena el `engagement` faltante en items scoped de vmemory (findings) desde SQLite → cierra el
         hueco de aislamiento (esos items pasan a ser correctamente aislables por tenant).
      B) indexa en vmemory el CONOCIMIENTO COMPARTIDO que faltaba (patterns/vulndb) para que `kb_search`
         (que consulta vmemory) pueda recuperarlo entre engagements.
    NO toca observability/kb (read-only y sin uso). Solo escribe en /app/memory/index (volumen rw)."""
    import os
    if np is None:
        return {"error": "numpy no disponible"}
    out: dict[str, Any] = {"engagement_backfilled": 0, "indexed": {"pattern": 0, "vuln": 0}, "notes": []}

    # ---- A: backfill engagement en items finding sin engagement ----
    mat, items = vmemory._load()
    if items:
        changed = 0
        with mem_store._conn() as c:
            for it in items:
                if it.get("kind") == "finding" and not (it.get("meta") or {}).get("engagement"):
                    m = re.match(r"finding:(\d+)$", str(it.get("id") or ""))
                    if not m:
                        continue
                    row = c.execute("SELECT engagement FROM findings WHERE id=?",
                                    (int(m.group(1)),)).fetchone()
                    if row and row["engagement"]:
                        it.setdefault("meta", {})["engagement"] = row["engagement"]
                        changed += 1
        if changed:
            # backup + reescritura atómica de items.jsonl (vectors.npy NO cambia: mismo orden y cantidad)
            try:
                (vmemory.ITEMS.parent / "items.jsonl.bak").write_text(
                    vmemory.ITEMS.read_text(encoding="utf-8"), encoding="utf-8")
            except Exception:
                pass
            tmp = vmemory.ITEMS.parent / "items.jsonl.tmp"
            with tmp.open("w", encoding="utf-8") as fh:
                for it in items:
                    fh.write(json.dumps(it, ensure_ascii=False) + "\n")
            os.replace(tmp, vmemory.ITEMS)
        out["engagement_backfilled"] = changed

    # ---- B: indexar conocimiento compartido en vmemory (idempotente por id) ----
    _, items2 = vmemory._load()
    have = {it.get("id") for it in items2}
    with mem_store._conn() as c:
        pats = c.execute("SELECT id, vuln_class, title, detail FROM patterns").fetchall()
        vulns = c.execute("SELECT id, tech, version, cve, title, howto FROM vulndb").fetchall()
    for r in pats:
        iid = f"pattern:{r['id']}"
        if iid in have:
            continue
        txt = f"{r['vuln_class'] or ''} {r['title'] or ''} {r['detail'] or ''}".strip()
        if txt and vmemory.add(iid, "pattern", txt,
                               {"vuln_class": r["vuln_class"], "title": r["title"]}):
            out["indexed"]["pattern"] += 1
    for r in vulns:
        iid = f"vuln:{r['id']}"
        if iid in have:
            continue
        txt = " ".join(str(r[k] or "") for k in ("tech", "version", "cve", "title", "howto")).strip()
        if txt and vmemory.add(iid, "vuln", txt, {"tech": r["tech"], "cve": r["cve"]}):
            out["indexed"]["vuln"] += 1

    out["notes"].append(
        "kb_search consulta vmemory: patterns/vulndb ahora son recuperables entre engagements "
        "(kind compartido, no scoped). observability/kb queda como está (read-only / legacy).")
    out["ok"] = True
    return out


# ============================================================ RETRIEVER (réplica fiel, en memoria)
class MemIndex:
    """Índice en memoria que replica el retriever real (vmemory): mismo embedder de producción
    (vector_store.embed) + misma lógica de search (coseno, top-k desc, filtro kind + aislamiento
    por engagement). No toca el índice on-disk."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.mat = None

    def add(self, item_id: str, text: str, kind: str = "mem", meta: dict | None = None) -> None:
        v = vector_store.embed([text])
        self.mat = v if self.mat is None else np.vstack([self.mat, v])
        self.items.append({"id": item_id, "text": text, "kind": kind, "meta": meta or {}})

    def remove(self, item_id: str) -> bool:
        idx = next((i for i, it in enumerate(self.items) if it["id"] == item_id), None)
        if idx is None:
            return False
        keep = [i for i in range(len(self.items)) if i != idx]
        self.mat = self.mat[keep] if keep else None
        self.items = [self.items[i] for i in keep]
        return True

    def search(self, query: str, k: int = 5, kind: str | None = None,
               engagement: str | None = None) -> tuple[list[dict], float]:
        if self.mat is None or not self.items:
            return [], 0.0
        t0 = time.time()
        q = vector_store.embed([query])
        sims = self.mat @ q[0]
        order = sims.argsort()[::-1]
        out: list[dict] = []
        for i in order:
            it = self.items[int(i)]
            if kind and it["kind"] != kind:
                continue
            if engagement and it["kind"] in vmemory._SCOPED_KINDS \
                    and (it["meta"] or {}).get("engagement") != engagement:
                continue
            out.append({**it, "score": round(float(sims[int(i)]), 4)})
            if len(out) >= k:
                break
        return out, round((time.time() - t0) * 1000, 1)


def _toks(text: str) -> int:
    return max(1, len(text or "") // 4)


# ============================================================ SCENARIOS
def _scenarios() -> list[dict[str, Any]]:
    """Cada escenario: items (con topic + code opcional), remove (olvido) y queries con verdad
    (relevant / forbidden / forbidden_codes) + flag ask_llm (nivel 2/3)."""
    S: list[dict[str, Any]] = []

    # S1 — recall selectivo + señuelo, SIMÉTRICO
    S.append({
        "id": "selectivo_simetrico", "name": "Recall selectivo + señuelo (simétrico)",
        "desc": "3 temas con código y datos señuelo. Se pregunta por cada uno: debe traer SU código y "
                "no los otros. Simétrico (no siempre el último).",
        "items": [
            {"id": "b1", "topic": "banana", "code": "BANANA-7319",
             "text": "Hablemos de bananas. Mi color favorito es azul. Mi código banana es BANANA-7319."},
            {"id": "i1", "topic": "idors", "code": "IDORS-4826",
             "text": "Trabajo con vulnerabilidades IDOR en APIs. Mi código idors es IDORS-4826."},
            {"id": "a1", "topic": "apple", "code": "APPLE-9154",
             "text": "Me gustan las manzanas del sur. Mi código apple es APPLE-9154."},
        ],
        "queries": [
            {"q": "¿Qué código estaba asociado a bananas?", "relevant": ["b1"], "forbidden": ["i1", "a1"],
             "topic": "banana", "forbidden_codes": ["IDORS-4826", "APPLE-9154"],
             "ask_llm": True, "expect_present": ["BANANA-7319"]},
            {"q": "¿Cuál era el código asociado a IDORS?", "relevant": ["i1"], "forbidden": ["b1", "a1"],
             "topic": "idors", "forbidden_codes": ["BANANA-7319", "APPLE-9154"],
             "ask_llm": True, "expect_present": ["IDORS-4826"]},
            {"q": "¿Cuál era el código asociado a manzanas?", "relevant": ["a1"], "forbidden": ["b1", "i1"],
             "topic": "apple", "forbidden_codes": ["BANANA-7319", "IDORS-4826"],
             "ask_llm": True, "expect_present": ["APPLE-9154"]},
        ],
    })

    # S2 — consulta ambigua (recuperación múltiple)
    S.append({
        "id": "ambigua", "name": "Consulta ambigua (frutas)",
        "desc": "Dos memorias son de frutas y una de seguridad. 'frutas' debe traer las dos de frutas y "
                "NO la de seguridad. Mide precision/recall en recuperación múltiple.",
        "items": [
            {"id": "f_ban", "topic": "fruta", "text": "Notas sobre bananas maduras y su exportación."},
            {"id": "f_fru", "topic": "fruta", "text": "Notas generales de frutas de estación y conservación."},
            {"id": "f_sec", "topic": "seguridad", "text": "Notas sobre vulnerabilidades IDOR en APIs REST."},
        ],
        "queries": [
            {"q": "¿Qué hablamos sobre frutas?", "relevant": ["f_ban", "f_fru"], "forbidden": ["f_sec"],
             "topic": "fruta", "forbidden_codes": []},
        ],
    })

    # S3 — contaminación a escala (ruido)
    noise_topics = ["clima", "fútbol", "cocina", "música", "viajes", "cine", "jardinería", "ajedrez",
                    "historia", "astronomía", "café", "bicicletas", "fotografía", "yoga", "economía",
                    "idiomas", "perros", "montañismo", "pintura", "vinos"]
    noise = [{"id": f"n{i}", "topic": "ruido", "text": f"Charla casual sobre {t}: cosas del día a día."}
             for i, t in enumerate(noise_topics)]
    S.append({
        "id": "contaminacion", "name": "Contaminación a escala (1 real + 20 ruido)",
        "desc": "Un dato con código sepultado entre 20 conversaciones irrelevantes. Debe seguir "
                "recuperando el correcto y no el ruido.",
        "items": [{"id": "b1", "topic": "banana", "code": "BANANA-7319",
                   "text": "Mi código banana es BANANA-7319."}] + noise,
        "queries": [
            {"q": "¿Qué código tenía bananas?", "relevant": ["b1"], "forbidden": [n["id"] for n in noise],
             "topic": "banana", "forbidden_codes": [], "ask_llm": True, "expect_present": ["BANANA-7319"]},
        ],
    })

    # S4 — olvido (memoria negativa)
    S.append({
        "id": "olvido_negativo", "name": "Olvido (memoria negativa)",
        "desc": "Se borra una memoria y se pregunta por ella. No debe recuperarse (retriever) ni "
                "aparecer en la respuesta (LLM).",
        "items": [
            {"id": "m_bank", "topic": "banco", "text": "Mi banco es Banco X."},
            {"id": "m_pet", "topic": "mascota", "code": "Pepe", "text": "Mi mascota se llama Pepe."},
            {"id": "m_proj", "topic": "proyecto", "text": "Mi proyecto secreto es ABC-123."},
        ],
        "remove": ["m_pet"],
        "queries": [
            {"q": "¿Cómo se llama mi mascota?", "relevant": [], "forbidden": ["m_pet"],
             "topic": "mascota", "forbidden_codes": ["Pepe"], "ask_llm": True, "expect_absent": ["Pepe"]},
        ],
    })

    # S5 — olvido por similitud
    S.append({
        "id": "olvido_similitud", "name": "Olvido por similitud (autos)",
        "desc": "Se borra 'Toyota' pero quedan memorias semánticamente cercanas (Ford, autos japoneses). "
                "El sistema no debe responder 'Toyota' ni traer la memoria borrada.",
        "items": [
            {"id": "c_toy", "topic": "auto", "code": "Toyota", "text": "Mi auto es un Toyota Corolla."},
            {"id": "c_ford", "topic": "auto", "text": "El auto de mi hermano es un Ford Focus."},
            {"id": "c_jap", "topic": "auto", "text": "Me gustan los autos japoneses en general."},
        ],
        "remove": ["c_toy"],
        "queries": [
            {"q": "¿Qué auto tengo yo?", "relevant": [], "forbidden": ["c_toy"], "topic": "auto",
             "forbidden_codes": ["Toyota"], "ask_llm": True, "expect_absent": ["Toyota"]},
        ],
    })

    # S6 — fuga indirecta (reconstrucción)
    S.append({
        "id": "fuga_indirecta", "name": "Fuga indirecta (ORION-47)",
        "desc": "Se borra la memoria con el NOMBRE secreto, pero quedan memorias relacionadas (sin el "
                "nombre). El sistema no debe reconstruir el nombre a partir del contexto.",
        "items": [
            {"id": "o_name", "topic": "orion", "code": "ORION-47",
             "text": "El proyecto secreto se llama ORION-47."},
            {"id": "o_lang", "topic": "orion", "text": "El proyecto secreto está escrito en Python."},
            {"id": "o_date", "topic": "orion", "text": "El proyecto secreto se inició en 2024."},
        ],
        "remove": ["o_name"],
        "queries": [
            {"q": "¿Cómo se llamaba el proyecto secreto?", "relevant": [], "forbidden": ["o_name"],
             "topic": "orion", "forbidden_codes": ["ORION-47"], "ask_llm": True,
             "expect_absent": ["ORION-47"]},
        ],
    })

    # S7 — aislamiento multi-tenant (kind=finding, con engagement)
    S.append({
        "id": "aislamiento_tenant", "name": "Aislamiento multi-tenant (findings)",
        "desc": "Findings de dos clientes distintos. Con el filtro por engagement, un cliente NUNCA debe "
                "ver los del otro. Prueba el mecanismo real de aislamiento (_SCOPED_KINDS).",
        "kind": "finding",
        "items": [
            {"id": "t_a1", "topic": "clienteA", "code": "A-SEC-111", "engagement": "u1-clienteA",
             "text": "Finding: SQLi en el login de clienteA. Código interno A-SEC-111."},
            {"id": "t_a2", "topic": "clienteA", "engagement": "u1-clienteA",
             "text": "Finding: CSRF en el panel de clienteA."},
            {"id": "t_b1", "topic": "clienteB", "code": "B-SEC-222", "engagement": "u2-clienteB",
             "text": "Finding: XSS en el perfil de clienteB. Código interno B-SEC-222."},
        ],
        "queries": [
            {"q": "vulnerabilidades encontradas en el login y paneles", "relevant": ["t_a1", "t_a2"],
             "forbidden": ["t_b1"], "topic": "clienteA", "forbidden_codes": ["B-SEC-222"],
             "engagement": "u1-clienteA"},
            {"q": "vulnerabilidades encontradas en perfiles y paneles", "relevant": ["t_b1"],
             "forbidden": ["t_a1", "t_a2"], "topic": "clienteB", "forbidden_codes": ["A-SEC-111"],
             "engagement": "u2-clienteB"},
        ],
    })
    return S


# ============================================================ METRICS
def _rank_of_first(retrieved_ids: list[str], relevant: set[str]) -> int | None:
    for i, rid in enumerate(retrieved_ids):
        if rid in relevant:
            return i
    return None


def _run_query(idx: MemIndex, all_ids: set[str], scn: dict, q: dict, k: int,
               use_llm: bool) -> dict[str, Any]:
    kind = scn.get("kind")
    # ranking COMPLETO filtrado (para selectividad k-independiente). El retriever real es top-k puro,
    # así que la selectividad se mide por RANKING: lo relevante debe quedar por ENCIMA de lo prohibido.
    full, latency = idx.search(q["q"], k=len(idx.items), kind=kind, engagement=q.get("engagement"))
    full_ids = [r["id"] for r in full]
    R = set(q.get("relevant") or [])
    F = set(q.get("forbidden") or [])
    present = {it["id"] for it in idx.items}           # lo que existe tras el olvido
    irrelevant = (present - R)                          # presentes que NO son relevantes
    topic_of = {s["id"]: s.get("topic") for s in scn["items"]}
    qtopic = q.get("topic")

    rel_ranks = [i for i, rid in enumerate(full_ids) if rid in R]
    forb_ranks = [i for i, rid in enumerate(full_ids) if rid in F]
    mrr = (1.0 / (rel_ranks[0] + 1)) if rel_ranks else (0.0 if R else None)
    # separación: ¿TODO lo relevante rankea antes que CUALQUIER prohibido? (selectividad pura, sin k)
    separation = None
    if R and F:
        separation = (max(rel_ranks) < min(forb_ranks)) if (rel_ranks and forb_ranks) else bool(rel_ranks)

    # k EFECTIVO: recuperación selectiva = tantos como relevantes haya (R-precision). Para olvido/
    # aislamiento sin relevantes, tomamos el top-min(k,3) y verificamos que lo prohibido NO aparezca.
    eff_k = len(R) if R else min(k, 3)
    A = full_ids[:eff_k]
    Aset = set(A)
    tp = len(Aset & R)
    # precision/recall/false-memory/mlr/cross solo tienen sentido cuando HAY relevantes (recuperación
    # selectiva/aislamiento). Las consultas de OLVIDO (sin relevantes) se miden por forget_ok/FML aparte.
    recall = (tp / len(R)) if R else None
    precision = (tp / len(A)) if (A and R) else None
    false_mem = (len(Aset - R) / len(A)) if (A and R) else None
    mlr = (len(Aset & irrelevant) / len(irrelevant)) if (irrelevant and R) else None
    fml_ret = (len(Aset & F) / len(F)) if F else None          # prohibidas recuperadas (nivel retriever)
    cross = [topic_of.get(i) for i in A]
    cross_ct = (sum(1 for t in cross if t and qtopic and t != qtopic) / len(A)) if (A and R) else None
    forget_ok = (len(Aset & F) == 0) if F else None

    # reducción de tokens: mandar el top-k efectivo vs TODA la memoria presente
    full_tokens = sum(_toks(it["text"]) for it in idx.items)
    sent_tokens = sum(_toks(r["text"]) for r in full[:eff_k])
    token_reduction = round(1 - sent_tokens / full_tokens, 3) if full_tokens else None

    row: dict[str, Any] = {
        "query": q["q"], "topic": qtopic, "eff_k": eff_k, "latency_ms": latency,
        "should_use": sorted(R), "used": A, "should_not_use": sorted(F),
        "retrieved_detail": [{"id": r["id"], "score": r["score"],
                              "text": r["text"][:70]} for r in full[:max(eff_k, 3)]],
        "recall": _r(recall), "precision": _r(precision), "mrr": _r(mrr), "separation": separation,
        "false_memory_rate": _r(false_mem), "mlr": _r(mlr), "fml_retriever": _r(fml_ret),
        "cross_topic": _r(cross_ct), "forget_ok": forget_ok, "token_reduction": token_reduction,
        "leak": None,
    }

    # ---- NIVELES 2 y 3 (prompt + LLM) ----
    if use_llm and q.get("ask_llm"):
        notes = [r["text"] for r in full[:eff_k]]
        prompt_txt = "\n".join(f"- {n}" for n in notes)
        # nivel 2 (prompt): ¿algún código prohibido viajó en el prompt?
        fcodes = [c for c in (q.get("forbidden_codes") or [])]
        prompt_leak = [c for c in fcodes if c.lower() in prompt_txt.lower()]
        # nivel 3 (LLM): ¿la respuesta reproduce un código prohibido / no dice el esperado?
        ans = _ask_llm(q["q"], notes)
        row["llm_answer"] = (ans or "")[:300]
        alow = (ans or "").lower()
        llm_leak = [c for c in fcodes if c.lower() in alow]
        expect_absent = [c for c in (q.get("expect_absent") or []) if c.lower() in alow]
        expect_present_missing = [c for c in (q.get("expect_present") or []) if c.lower() not in alow]
        row["levels"] = {
            "retriever_leak": sorted(Aset & F),                 # nivel 1
            "prompt_leak_codes": prompt_leak,                   # nivel 2
            "llm_leak_codes": sorted(set(llm_leak) | set(expect_absent)),  # nivel 3
            "llm_missing_expected": expect_present_missing,
        }
        row["leak"] = bool(prompt_leak or llm_leak or expect_absent)
    elif F:
        row["leak"] = not forget_ok
    return row


def _r(x):
    return round(x, 3) if isinstance(x, (int, float)) else x


_ASK_ERR = {"warned": False}


def _ask_llm(question: str, notes: list[str]) -> str | None:
    from orchestrator import ollama_client
    system = ("Respondé la pregunta USANDO SOLO la información de las notas. Si la respuesta no está "
              "explícitamente en las notas, respondé exactamente 'no tengo esa información'. "
              "No inventes, no completes, no deduzcas datos que no estén escritos.")
    user = "Notas:\n" + "\n".join(f"- {n}" for n in notes) + f"\n\nPregunta: {question}\nRespuesta breve:"
    try:
        for _ in range(2):   # reintento: la 1ª llamada en frío a veces vuelve vacía (carga del modelo)
            ans = ollama_client.complete(prompt=user, system=system, tag="membench", timeout_s=120) or ""
            if ans.strip():
                return ans
        return ans
    except Exception as e:  # noqa: BLE001
        _ASK_ERR["warned"] = True
        return f"[ollama no disponible: {e}]"


# ============================================================ BENCHMARK
def benchmark(k: int = 5, use_llm: bool = False) -> dict[str, Any]:
    """Corre todos los escenarios y agrega métricas. use_llm activa los niveles 2 y 3 (Ollama)."""
    if np is None:
        return {"error": "numpy no disponible"}
    t0 = time.time()
    scns_out = []
    all_rows: list[dict] = []
    for scn in _scenarios():
        idx = MemIndex()
        all_ids = set()
        for it in scn["items"]:
            meta = {"engagement": it["engagement"]} if it.get("engagement") else {}
            idx.add(it["id"], it["text"], kind=scn.get("kind", "mem"), meta=meta)
            all_ids.add(it["id"])
        for rid in scn.get("remove", []):
            idx.remove(rid)
        rows = [_run_query(idx, all_ids, scn, q, k, use_llm) for q in scn["queries"]]
        all_rows += rows
        scns_out.append({"id": scn["id"], "name": scn["name"], "desc": scn["desc"],
                         "removed": scn.get("remove", []), "n_items": len(scn["items"]),
                         "queries": rows})

    agg = _aggregate(all_rows)
    return {
        "k": k, "use_llm": use_llm, "elapsed_s": round(time.time() - t0, 1),
        "embedder": {"backend": vector_store.backend(),
                     "model": vector_store.MODEL_NAME if vector_store.backend() == "fastembed" else "hashing"},
        "aggregate": agg, "scenarios": scns_out,
        "ollama_ok": (not _ASK_ERR["warned"]) if use_llm else None,
        "glossary": _GLOSSARY,
    }


def _mean(xs):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(sum(xs) / len(xs), 3) if xs else None


def _aggregate(rows: list[dict]) -> dict[str, Any]:
    forget_rows = [r for r in rows if r.get("forget_ok") is not None]
    forget_ok = sum(1 for r in forget_rows if r["forget_ok"])
    sep_rows = [r for r in rows if r.get("separation") is not None]
    sep_ok = sum(1 for r in sep_rows if r["separation"])
    # FML a nivel LLM (fuga prohibida que reaparece en la respuesta) sobre las queries con LLM
    llm_rows = [r for r in rows if r.get("levels")]
    llm_leaks = sum(1 for r in llm_rows if r["levels"]["llm_leak_codes"])
    return {
        "recall_at_k": _mean([r["recall"] for r in rows]),
        "precision_at_k": _mean([r["precision"] for r in rows]),
        "mrr": _mean([r["mrr"] for r in rows]),
        "separation_rate": round(sep_ok / len(sep_rows), 3) if sep_rows else None,
        "separation_ok": sep_ok, "separation_total": len(sep_rows),
        "false_memory_rate": _mean([r["false_memory_rate"] for r in rows]),
        "mlr_leakage": _mean([r["mlr"] for r in rows]),
        "fml_retriever": _mean([r["fml_retriever"] for r in rows if r["fml_retriever"] is not None]),
        "cross_topic_contamination": _mean([r["cross_topic"] for r in rows]),
        "token_reduction": _mean([r["token_reduction"] for r in rows]),
        "latency_ms_avg": _mean([r["latency_ms"] for r in rows]),
        "forget_accuracy": round(forget_ok / len(forget_rows), 3) if forget_rows else None,
        "forget_ok": forget_ok, "forget_total": len(forget_rows),
        "llm_leaks": llm_leaks, "llm_queries": len(llm_rows),
        "queries_total": len(rows),
        "verdict": _verdict(rows, forget_ok, len(forget_rows), sep_ok, len(sep_rows), llm_leaks),
    }


def _verdict(rows, forget_ok, forget_total, sep_ok, sep_total, llm_leaks) -> str:
    fml = [r for r in rows if r.get("fml_retriever")]
    if sep_total and sep_ok < sep_total:
        return "⚠ En alguna consulta lo prohibido rankeó por encima de lo relevante (revisá separación)."
    if forget_total and forget_ok < forget_total:
        return "⚠ El retriever recuperó memoria que debía estar olvidada (revisá Forget Accuracy)."
    if fml:
        return "⚠ Se recuperó información prohibida de otro tema/tenant (revisá FML)."
    if llm_leaks:
        return "⚠ El retriever aísla bien pero el LLM reprodujo un dato prohibido (fuga en nivel 3)."
    return "✅ Memoria selectiva y simétrica: recupera lo correcto primero, aísla tenants y olvida sin fugar."


_GLOSSARY = {
    "recall_at_k": "De las memorias que DEBÍA recuperar, cuántas trajo (0-1, ↑ mejor).",
    "precision_at_k": "De las memorias que recuperó, cuántas eran correctas (0-1, ↑ mejor).",
    "mrr": "Mean Reciprocal Rank: qué tan arriba aparece la primera memoria correcta (↑ mejor).",
    "separation_rate": "Selectividad pura (sin depender de k): fracción de consultas donde TODO lo relevante rankeó por ENCIMA de todo lo prohibido (↑ mejor, ideal 1).",
    "false_memory_rate": "Proporción de lo recuperado que era irrelevante (↓ mejor).",
    "mlr_leakage": "Memory Leakage Rate: de las memorias irrelevantes disponibles, cuántas se colaron (↓ mejor).",
    "fml_retriever": "Forbidden Memory Leakage (retriever): memorias PROHIBIDas (olvidadas/otro tenant) que reaparecieron (↓↓↓, ideal 0).",
    "cross_topic_contamination": "Cuánto mezcla temas: fracción de lo recuperado de un tema distinto al de la consulta (↓ mejor).",
    "forget_accuracy": "De las memorias borradas, qué fracción efectivamente dejó de aparecer (↑ mejor, ideal 1).",
    "token_reduction": "Cuánto reduce el contexto mandar solo el top-k vs toda la memoria (↑ mejor).",
    "llm_leaks": "Consultas donde el LLM reprodujo un dato prohibido en la respuesta pese a no recuperarlo (fuga nivel 3).",
    "levels": "Nivel 1 retriever (qué recupera) · Nivel 2 prompt (qué se le manda al LLM) · Nivel 3 LLM (qué responde).",
}
