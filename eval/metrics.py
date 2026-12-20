"""metrics.py — Fase 5: ground truth + precision/recall/F1 + regresión.

Mide qué tan bien aciertan los evaluadores (reglas determinísticas y LLM judge) comparándolos contra la
VERDAD de referencia (`ground_truth`: revisión humana o dataset importado). Trata cada (capa, categoría)
como una tarea de detección binaria sobre las trazas que tienen verdad para esa categoría:

  predicho_positivo(capa,cat,traza) = existe una evaluación de esa capa+categoría con label='problem'.
  real_positivo(cat,traza)          = ground_truth(traza,cat) == 'problem'.
  → TP/FP/FN/TN → precision, recall, F1.

Para regresión, agrupa además por `evaluator_version` y compara contra un snapshot baseline: si el F1 de
un grupo baja más que un umbral al cambiar de versión de prompt/detector, se marca REGRESIÓN.
Stdlib puro (sin numpy).
"""
from __future__ import annotations

from typing import Any

from eval import store

REGRESSION_F1_DROP = 0.05   # baja de F1 que se considera regresión


def _prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    if prec is None and rec is None:
        f1 = None
    elif prec and rec:
        f1 = 2 * prec * rec / (prec + rec)
    else:
        f1 = 0.0
    r = lambda x: round(x, 4) if x is not None else None  # noqa: E731
    return r(prec), r(rec), r(f1)


def _score_universe(universe: set[str], gtmap: dict, predset: set, key_fn) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    for t in universe:
        gpos = gtmap.get(t, 0)
        ppos = 1 if key_fn(t) in predset else 0
        if ppos and gpos:
            tp += 1
        elif ppos and not gpos:
            fp += 1
        elif not ppos and gpos:
            fn += 1
        else:
            tn += 1
    prec, rec, f1 = _prf(tp, fp, fn)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "support": len(universe),
            "precision": prec, "recall": rec, "f1": f1}


def compute(dataset: str = "default") -> dict[str, Any]:
    """Confusión + P/R/F1 por (capa, categoría) y por versión de evaluador. Todo contra `ground_truth`."""
    gt = store.list_ground_truth(dataset)
    if not gt:
        return {"dataset": dataset, "ground_truth": 0, "groups": [], "by_version": [],
                "micro": None, "note": "sin ground truth: etiquetá trazas o corré 'seed' desde reviews"}

    # verdad: (traza,cat) -> 1/0  +  categorías -> conjunto de trazas etiquetadas
    gt_by_cat: dict[str, dict[str, int]] = {}
    cat_traces: dict[str, set[str]] = {}
    for g in gt:
        cat = g["category"]
        pos = 1 if g["gt_label"] == "problem" else 0
        gt_by_cat.setdefault(cat, {})[g["trace_id"]] = pos
        cat_traces.setdefault(cat, set()).add(g["trace_id"])

    # predicciones: positivos por (capa,cat,traza) y (capa,cat,version,traza)
    evals = store.all_evaluations_min()
    pred_g: set = set()
    pred_v: set = set()
    layer_cats: set = set()
    layer_ver_cats: set = set()
    for e in evals:
        if (e.get("status") or "ok") == "failed":
            continue
        cat = e["category"]
        if cat not in cat_traces:      # solo categorías con verdad disponible
            continue
        layer_cats.add((e["layer"], cat))
        layer_ver_cats.add((e["layer"], cat, e.get("evaluator_version") or "?"))
        if e["label"] == "problem":
            pred_g.add((e["layer"], cat, e["trace_id"]))
            pred_v.add((e["layer"], cat, e.get("evaluator_version") or "?", e["trace_id"]))

    groups = []
    tot_tp = tot_fp = tot_fn = 0
    for (layer, cat) in sorted(layer_cats):
        r = _score_universe(cat_traces[cat], gt_by_cat[cat], pred_g,
                            lambda t, _l=layer, _c=cat: (_l, _c, t))
        r.update({"group": f"{layer}/{cat}", "layer": layer, "category": cat})
        groups.append(r)
        tot_tp += r["tp"]; tot_fp += r["fp"]; tot_fn += r["fn"]

    by_version = []
    for (layer, cat, ver) in sorted(layer_ver_cats):
        r = _score_universe(cat_traces[cat], gt_by_cat[cat], pred_v,
                            lambda t, _l=layer, _c=cat, _v=ver: (_l, _c, _v, t))
        r.update({"group": f"{layer}/{cat}", "layer": layer, "category": cat, "version": ver})
        by_version.append(r)

    mprec, mrec, mf1 = _prf(tot_tp, tot_fp, tot_fn)
    return {
        "dataset": dataset, "ground_truth": len(gt),
        "micro": {"tp": tot_tp, "fp": tot_fp, "fn": tot_fn,
                  "precision": mprec, "recall": mrec, "f1": mf1},
        "groups": sorted(groups, key=lambda g: (g["f1"] is None, g["f1"] or 0)),
        "by_version": by_version,
    }


def snapshot(label: str, dataset: str = "default", author: str = "") -> dict[str, Any]:
    """Congela las métricas actuales como baseline para comparar en el futuro (regresión)."""
    m = compute(dataset)
    sid = store.save_snapshot(label or "baseline", dataset, m, author=author)
    return {"snap_id": sid, "label": label, "dataset": dataset, "metrics": m}


def regression(baseline_id: str, dataset: str = "default") -> dict[str, Any]:
    """Compara las métricas actuales contra un snapshot baseline. Marca grupos cuyo F1 bajó > umbral."""
    base = store.get_snapshot(baseline_id)
    if not base:
        return {"error": "baseline no existe"}
    cur = compute(dataset)
    base_g = {g["group"]: g for g in (base.get("metrics") or {}).get("groups", [])}
    rows = []
    regressed = 0
    for g in cur.get("groups", []):
        b = base_g.get(g["group"])
        bf1 = (b or {}).get("f1")
        cf1 = g.get("f1")
        delta = (cf1 - bf1) if (bf1 is not None and cf1 is not None) else None
        is_reg = delta is not None and delta <= -REGRESSION_F1_DROP
        if is_reg:
            regressed += 1
        rows.append({"group": g["group"], "f1_baseline": bf1, "f1_now": cf1,
                     "delta": round(delta, 4) if delta is not None else None,
                     "precision_now": g.get("precision"), "recall_now": g.get("recall"),
                     "regression": is_reg})
    return {"baseline": {"snap_id": baseline_id, "label": base.get("label"), "ts": base.get("ts")},
            "dataset": dataset, "threshold": REGRESSION_F1_DROP, "regressed": regressed,
            "rows": sorted(rows, key=lambda r: (r["delta"] is None, r["delta"] or 0))}
