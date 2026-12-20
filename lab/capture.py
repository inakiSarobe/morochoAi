"""capture.py — Ingesta del I/O a la tabla `iolog` (grano fino, para análisis).

Fuentes por job:
  1) <job>.raw.jsonl  → stream-json COMPLETO de claude (sin truncar). Es la fuente rica:
       - assistant.text            → claude/out/text
       - assistant.tool_use.input  → tool/in/<Bash|Read|…>  (lo que RECIBE la tool: comando/archivo)
       - user.tool_result.content  → tool/out/<tool>        (lo que DEVUELVE la tool: acá se van los tokens)
  2) <job>.jsonl (eventos)         → fallback COARSE para jobs viejos sin raw (salidas truncadas).

Ollama se registra en vivo desde ollama_client (in/out con conteo real de tokens).
Claude INPUT (system+contexto+orden) se registra en app.attack al crear el job.

Idempotente: cada job se ingiere una sola vez (tabla iolog_done). El raw se borra tras ingerir
(para no acumular gigas en disco); los eventos truncados quedan para la consola.
"""
from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any, Iterator

from memory import store

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs" / "jobs"


def _iter_json(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def _tool_detail(inp: dict[str, Any]) -> str:
    for k in ("command", "file_path", "path", "pattern", "url", "query"):
        v = inp.get(k)
        if v:
            return str(v)
    return ""


def _load_timings(raw_path: Path) -> list[float | None]:
    """Timestamps por línea (1 wall-clock por línea de raw.jsonl, mismo orden). El bridge lo escribe en
    <job>.timings.jsonl. Ausente en jobs viejos → lista vacía (sin duración de tool, degrada bien)."""
    tf = raw_path.parent / raw_path.name.replace(".raw.jsonl", ".timings.jsonl")
    out: list[float | None] = []
    if not tf.exists():
        return out
    for ln in tf.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        try:
            out.append(float(ln))
        except ValueError:
            out.append(None)
    return out


def ingest_raw(job_id: str, engagement: str | None, raw_path: Path) -> list[dict]:
    """Parsea el stream-json crudo → filas iolog. Con el sidecar de timings, empareja cada
    tool_use→tool_result por `tool_use_id` y computa la DURACIÓN real de la tool (ms), que se guarda en la
    fila de salida (source=tool, direction=out)."""
    line_ts = _load_timings(raw_path)
    id2name: dict[str, str] = {}
    id2ts_call: dict[str, float] = {}   # tool_use_id → wall-clock del pedido de la tool
    turn = 0
    rows: list[dict] = []
    # iteramos por índice de línea para alinear 1:1 con line_ts (que incluye TODAS las líneas del raw).
    for idx, line in enumerate(raw_path.read_text(encoding="utf-8", errors="replace").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts = line_ts[idx] if idx < len(line_ts) else None
        t = obj.get("type")
        if t == "assistant":
            turn += 1
            msg = obj.get("message") or {}
            for part in msg.get("content") or []:
                if not isinstance(part, dict):
                    continue
                pt = part.get("type")
                if pt == "text" and part.get("text"):
                    rows.append(dict(source="claude", direction="out", channel="text", job_id=job_id,
                                     engagement=engagement, content=part["text"], turn_idx=turn))
                elif pt == "tool_use":
                    name = part.get("name") or "tool"
                    tid = part.get("id")
                    if tid:
                        id2name[tid] = name
                        if ts is not None:
                            id2ts_call[tid] = ts   # cuándo Claude pidió esta tool
                    inp = part.get("input") or {}
                    rows.append(dict(source="tool", direction="in", channel=name, job_id=job_id,
                                     engagement=engagement, detail=_tool_detail(inp),
                                     content=json.dumps(inp, ensure_ascii=False), turn_idx=turn))
        elif t == "user":
            msg = obj.get("message") or {}
            for part in msg.get("content") or []:
                if not (isinstance(part, dict) and part.get("type") == "tool_result"):
                    continue
                tid = part.get("tool_use_id")
                name = id2name.get(tid, "tool")
                txt = part.get("content")
                if isinstance(txt, list):
                    txt = " ".join(b.get("text", "") for b in txt if isinstance(b, dict))
                dur = None
                if ts is not None and tid in id2ts_call:
                    d = (ts - id2ts_call[tid]) * 1000.0   # tiempo entre pedido y resultado = ejecución
                    if d >= 0:
                        dur = int(round(d))
                rows.append(dict(source="tool", direction="out", channel=name, job_id=job_id,
                                 engagement=engagement, content=txt or "",
                                 is_error=bool(part.get("is_error")), turn_idx=turn, duration_ms=dur))
    return rows


def ingest_events(job_id: str, engagement: str | None, ev_path: Path) -> list[dict]:
    """Fallback COARSE para jobs viejos: reconstruye desde los eventos truncados.
    Los eventos de SALIDA perdieron el nombre de la tool (el parser los rotula 'tool'); lo recuperamos
    emparejando cada salida con su 'start' anterior en orden (cola FIFO) → así el split bash/lectura
    también funciona en lo histórico (es un PISO: las salidas están truncadas a ~2000 chars)."""
    turn = 0
    rows: list[dict] = []
    claude_text: list[str] = []
    pending: deque[str] = deque()   # nombres de tools con start pero sin output aún (FIFO)
    for ev in _iter_json(ev_path):
        et = ev.get("type")
        if et == "ai_token" and ev.get("agent") == "claude" and ev.get("text"):
            claude_text.append(ev["text"])
        elif et == "tool" and ev.get("action") == "start":
            turn += 1
            name = ev.get("tool") or "tool"
            pending.append(name)
            rows.append(dict(source="tool", direction="in", channel=name,
                             job_id=job_id, engagement=engagement, detail=ev.get("detail") or "",
                             content=ev.get("detail") or "", turn_idx=turn))
        elif et == "tool" and ev.get("action") == "output" and ev.get("partial"):
            name = pending.popleft() if pending else (ev.get("tool") or "tool")
            rows.append(dict(source="tool", direction="out", channel=name,
                             job_id=job_id, engagement=engagement, content=ev["partial"], turn_idx=turn))
    if claude_text:
        rows.append(dict(source="claude", direction="out", channel="text", job_id=job_id,
                         engagement=engagement, content=" ".join(claude_text), turn_idx=turn or 1))
    return rows


def ingest_job(job_id: str, engagement: str | None, *, force: bool = False) -> int:
    """Ingiere un job a iolog (raw si existe, si no eventos). Idempotente. Borra el raw tras ingerir.
    Escribe TODAS las filas del job en una sola transacción (bulk)."""
    if not force and store.iolog_is_done(job_id):
        return 0
    raw = LOGS / f"{job_id}.raw.jsonl"
    ev = LOGS / f"{job_id}.jsonl"
    rows: list[dict] = []
    used_raw = False
    if raw.exists() and raw.stat().st_size > 0:
        rows = ingest_raw(job_id, engagement, raw)
        used_raw = True
    elif ev.exists():
        rows = ingest_events(job_id, engagement, ev)
    n = store.log_io_bulk(rows)
    store.iolog_mark_done(job_id)
    if used_raw:
        for f in (raw, LOGS / f"{job_id}.timings.jsonl"):
            try:
                f.unlink()   # ya está en iolog (con duración) → liberamos disco
            except Exception:
                pass
    return n


def backfill_all(force: bool = False) -> dict[str, int]:
    """Ingiere todos los jobs conocidos que falten (para poblar el histórico)."""
    jobs = 0
    rows = 0
    for j in store.all_jobs():
        if force or not store.iolog_is_done(j["job_id"]):
            rows += ingest_job(j["job_id"], j.get("engagement"), force=force)
            jobs += 1
    return {"jobs": jobs, "rows": rows}
