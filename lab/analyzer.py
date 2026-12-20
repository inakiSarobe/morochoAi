"""analyzer.py — Análisis de datos sobre iolog: ¿dónde se van los tokens/tiempo? ¿hay bucles?

Responde exactamente lo que pediste:
  - dónde se van los tokens  → by_source / by_channel / sinks / biggest_outputs
  - bucles                    → loops (mismo comando/lectura repetido)
  - demoras                   → delays (llamadas ollama lentas + jobs largos)
  - errores / fallos lógicos  → errors (tool_result con error, ollama caído)
Todo derivado de SQL sobre iolog + jobs. Sin content pesado (solo tamaños) → liviano.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from memory import store


def _pct(part: float, whole: float) -> float:
    return round(100.0 * part / whole, 1) if whole else 0.0


def analyze(engagement: str | None = None, user_prefix: str | None = None) -> dict[str, Any]:
    rows = store.iolog_rows(engagement=engagement or None)   # sin content (liviano)
    jobs = store.all_jobs()
    if engagement:
        jobs = [j for j in jobs if j.get("engagement") == engagement]
    elif user_prefix:      # aislamiento: solo el usuario (todos sus engagements)
        rows = [r for r in rows if str(r.get("engagement", "")).startswith(user_prefix)]
        jobs = [j for j in jobs if str(j.get("engagement", "")).startswith(user_prefix)]

    total_tok = sum(int(r["approx_tokens"] or 0) for r in rows)
    total_chars = sum(int(r["n_chars"] or 0) for r in rows)

    # ---- por fuente × dirección (claude/tool/ollama × in/out) ----
    src: dict[tuple, dict] = defaultdict(lambda: {"rows": 0, "chars": 0, "tok": 0})
    chan: dict[tuple, dict] = defaultdict(lambda: {"rows": 0, "chars": 0, "tok": 0})
    for r in rows:
        k = (r["source"], r["direction"])
        d = src[k]; d["rows"] += 1; d["chars"] += int(r["n_chars"] or 0); d["tok"] += int(r["approx_tokens"] or 0)
        ck = (r["source"], r["channel"] or "?", r["direction"])
        c = chan[ck]; c["rows"] += 1; c["chars"] += int(r["n_chars"] or 0); c["tok"] += int(r["approx_tokens"] or 0)

    by_source = sorted(
        [{"source": s, "direction": dr, "rows": v["rows"], "chars": v["chars"],
          "approx_tokens": v["tok"], "pct": _pct(v["tok"], total_tok)}
         for (s, dr), v in src.items()],
        key=lambda x: x["approx_tokens"], reverse=True)

    by_channel = sorted(
        [{"source": s, "channel": ch, "direction": dr, "rows": v["rows"], "chars": v["chars"],
          "approx_tokens": v["tok"], "pct": _pct(v["tok"], total_tok)}
         for (s, ch, dr), v in chan.items()],
        key=lambda x: x["approx_tokens"], reverse=True)

    # ---- sinks: los canales de SALIDA que más contexto meten a claude (tool/out) ----
    sinks = [c for c in by_channel if c["direction"] == "out" and c["source"] == "tool"][:12]

    # ---- biggest single outputs: el peor offensor individual (una sola salida enorme) ----
    outs = [r for r in rows if r["source"] == "tool" and r["direction"] == "out"]
    biggest = sorted(outs, key=lambda r: int(r["n_chars"] or 0), reverse=True)[:15]
    biggest_outputs = [{"job_id": r["job_id"], "engagement": r["engagement"], "channel": r["channel"],
                        "detail": r["detail"], "n_chars": r["n_chars"], "approx_tokens": r["approx_tokens"],
                        "turn_idx": r["turn_idx"]} for r in biggest]

    # ---- loops: mismo comando/lectura repetido (posible bucle o trabajo redundante) ----
    ins = [r for r in rows if r["source"] == "tool" and r["direction"] == "in"]
    loop_map: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "jobs": set(), "detail": "", "channel": ""})
    for r in ins:
        sig_detail = (r["detail"] or "").strip()
        if not sig_detail:
            continue
        key = (r["channel"], sig_detail)
        m = loop_map[key]
        m["count"] += 1; m["jobs"].add(r["job_id"]); m["detail"] = sig_detail; m["channel"] = r["channel"]
    loops = sorted(
        [{"channel": m["channel"], "detail": m["detail"], "count": m["count"],
          "distinct_jobs": len(m["jobs"])}
         for m in loop_map.values() if m["count"] >= 3],
        key=lambda x: x["count"], reverse=True)[:20]

    # ---- ollama: uso, offload, latencia, por tarea ----
    orows = [r for r in rows if r["source"] == "ollama"]
    o_in = [r for r in orows if r["direction"] == "in"]
    o_out = [r for r in orows if r["direction"] == "out"]
    o_durs = [int(r["duration_ms"] or 0) for r in o_out if r["duration_ms"]]
    o_by_tag: dict[str, dict] = defaultdict(lambda: {"calls": 0, "tok_in": 0, "tok_out": 0, "ms": 0, "err": 0})
    for r in o_out:
        tg = o_by_tag[r["channel"] or "generate"]
        tg["calls"] += 1; tg["tok_out"] += int(r["approx_tokens"] or 0)
        tg["ms"] += int(r["duration_ms"] or 0); tg["err"] += int(r["is_error"] or 0)
    for r in o_in:
        o_by_tag[r["channel"] or "generate"]["tok_in"] += int(r["approx_tokens"] or 0)
    ollama = {
        "calls": len(o_out),
        "tokens_in": sum(int(r["approx_tokens"] or 0) for r in o_in),
        "tokens_out": sum(int(r["approx_tokens"] or 0) for r in o_out),
        "avg_ms": round(sum(o_durs) / len(o_durs), 0) if o_durs else 0,
        "max_ms": max(o_durs) if o_durs else 0,
        "errors": sum(int(r["is_error"] or 0) for r in o_out),
        "by_tag": sorted([{"tag": k, **v, "avg_ms": round(v["ms"] / v["calls"]) if v["calls"] else 0}
                          for k, v in o_by_tag.items()], key=lambda x: x["tok_out"], reverse=True),
        "slowest": sorted(
            [{"job_id": r["job_id"], "tag": r["channel"], "ms": r["duration_ms"],
              "chars_in": None} for r in o_out if r["duration_ms"]],
            key=lambda x: x["ms"] or 0, reverse=True)[:10],
    }

    # ---- redundancia: salidas IDÉNTICAS repetidas (bucle real; ej: mismo bloqueo RoE 13×) ----
    redundancy = store.iolog_redundancy(engagement or None, min_repeat=3, limit=20,
                                        prefix=(None if engagement else user_prefix))

    # ---- errores (fallos): tool_result con error + ollama caído ----
    errs: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "sample": ""})
    for r in rows:
        if int(r["is_error"] or 0):
            k = (r["source"], r["channel"] or "?")
            e = errs[k]; e["count"] += 1
            if not e["sample"]:
                e["sample"] = r["detail"] or ""
    errors = sorted([{"source": s, "channel": ch, "count": v["count"], "sample": v["sample"]}
                     for (s, ch), v in errs.items()], key=lambda x: x["count"], reverse=True)

    # ---- demoras: jobs más largos (de la tabla jobs) ----
    slow_jobs = sorted(
        [{"job_id": j["job_id"], "engagement": j["engagement"], "prompt": (j.get("prompt") or "")[:80],
          "duration_s": round((j.get("duration_ms") or 0) / 1000.0, 1), "num_turns": j.get("num_turns"),
          "num_tools": j.get("num_tools"), "cost_usd": j.get("cost_usd")}
         for j in jobs if j.get("duration_ms")],
        key=lambda x: x["duration_s"], reverse=True)[:10]

    # ---- veredicto legible ----
    verdict: list[str] = []
    tool_out_tok = sum(c["approx_tokens"] for c in by_channel
                       if c["source"] == "tool" and c["direction"] == "out")
    if total_tok:
        verdict.append(f"Salidas de herramientas = {tool_out_tok} tok (~{_pct(tool_out_tok, total_tok)}% "
                       "de todo lo que entra al contexto de Claude).")
    if sinks:
        top = sinks[0]
        verdict.append(f"Mayor sumidero: salidas de {top['channel']} → {top['approx_tokens']} tok "
                       f"(~{top['pct']}%).")
    if biggest_outputs:
        b = biggest_outputs[0]
        verdict.append(f"Peor salida individual: {b['channel']} «{(b['detail'] or '')[:60]}» = "
                       f"{b['n_chars']} chars en un solo golpe.")
    if loops:
        lp = loops[0]
        verdict.append(f"Posible bucle/redundancia: {lp['channel']} «{lp['detail'][:60]}» se repitió "
                       f"{lp['count']}×.")
    if redundancy:
        rd = redundancy[0]
        verdict.append(f"Salida repetida {rd['n']}× (idéntica) en {rd['channel']}: "
                       f"«{(rd['head'] or '').strip()[:60]}» — trabajo redundante.")
    if ollama["calls"]:
        verdict.append(f"Ollama procesó {ollama['tokens_in'] + ollama['tokens_out']} tok en "
                       f"{ollama['calls']} llamadas (offload; ~{round(sum(o_durs) / 1000.0, 1)}s totales).")
    if errors:
        verdict.append(f"Errores detectados: {sum(e['count'] for e in errors)} "
                       f"({', '.join(e['channel'] for e in errors[:3])}).")

    return {
        "scope": engagement or "all",
        "totals": {"rows": len(rows), "approx_tokens": total_tok, "chars": total_chars,
                   "jobs": len(jobs), "ingested": store.iolog_stats().get("jobs_ingested", 0)},
        "by_source": by_source,
        "by_channel": by_channel[:25],
        "sinks": sinks,
        "biggest_outputs": biggest_outputs,
        "loops": loops,
        "redundancy": redundancy,
        "ollama": ollama,
        "errors": errors,
        "delays": {"slow_jobs": slow_jobs, "slow_ollama": ollama["slowest"]},
        "verdict": verdict,
    }
