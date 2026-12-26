"""support_ai.py — Fachada de la CAPA DE APOYO con cascada de tiers (IA local → APIs free → Claude).

El sistema tiene dos cerebros: el MOTOR que ataca (Claude Code, siempre) y la CAPA DE APOYO (tareas
cerradas: clasificar, resumir, leer/analizar, juez). Esta fachada enruta cada tarea de apoyo por una
cascada barata-primero, validada:

    para cada tier en el orden configurado (p.ej. ["local","free"]):
        pedí la respuesta a ese tier
        si NO está disponible  -> probá el siguiente tier
        si responde pero NO pasa el validador -> reintento / siguiente tier
        si pasa el validador -> devolvela
    si NINGÚN tier de apoyo sirvió -> devolvé None  (el llamador cae a Claude, el cerebro pago)

Así la respuesta mala nunca se usa (solo escala), y a Claude solo le llega lo que ni la local ni las free
pudieron hacer bien. El orden por tarea es CONFIGURABLE por el dueño (auth.store.free_api_routing):
p.ej. las tareas pesadas (analyze/judge) arrancan en free; las chicas (classify/route/summarize) en local.

Reemplaza las llamadas directas a ollama_client en los consumidores: mismas funciones y firmas, para que
sea drop-in. ollama_client sigue existiendo como backend LOCAL de bajo nivel.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from orchestrator import ollama_client          # noqa: E402  (backend local)
from orchestrator import free_api_client         # noqa: E402  (backend free, con rotación)


# Orden de tiers por tarea POR DEFECTO. Lo chico/liviano arranca local; lo pesado de apoyo arranca free
# (que hoy, cuando la local no da, se iba a Claude pago). El dueño puede pisar esto por tarea.
_DEFAULT_ROUTING: dict[str, list[str]] = {
    "classify":  ["local", "free"],
    "route":     ["local", "free"],
    "summarize": ["local", "free"],
    "analyze":   ["free", "local"],
    "judge":     ["free", "local"],
    "generate":  ["local", "free"],
}


def _store():
    from auth import store as auth_store
    return auth_store


def _order(task: str) -> list[str]:
    """Orden de tiers para la tarea: lo que configuró el dueño, si no el default."""
    user: dict[str, Any] = {}
    try:
        user = _store().free_api_routing()
    except Exception:
        user = {}
    order = user.get(task) or _DEFAULT_ROUTING.get(task) or ["local", "free"]
    return [t for t in order if t in ("local", "free")]


def _call_local(prompt: str, system: Optional[str], fmt_json: bool, timeout_s: Optional[int],
                model: Optional[str], tag: str, eng: Optional[str], job: Optional[str]) -> Optional[str]:
    if not ollama_client._enabled():
        return None
    return ollama_client._raw_generate(prompt, system=system, model=model, fmt_json=fmt_json,
                                       tag=tag, timeout_s=timeout_s, engagement=eng, job_id=job)


def _call_free(prompt: str, system: Optional[str], fmt_json: bool, timeout_s: int, max_tokens: int,
               tag: str, eng: Optional[str], job: Optional[str]) -> Optional[str]:
    if not free_api_client.enabled():
        return None
    return free_api_client.generate(prompt, system=system, fmt_json=fmt_json, timeout_s=timeout_s,
                                    max_tokens=max_tokens, tag=tag, engagement=eng, job_id=job)


def _run(task: str, prompt: str, validate: Callable[[str], Any], *, system: Optional[str] = None,
         fmt_json: bool = False, timeout_local: Optional[int] = None, timeout_free: int = 60,
         max_tokens: int = 1024, retries: int = 1, model: Optional[str] = None,
         tag: str = "generate", engagement: Optional[str] = None,
         job_id: Optional[str] = None) -> Any:
    """Corre la tarea por la cascada de tiers. Devuelve el valor validado o None (caer a Claude)."""
    for tier in _order(task):
        for _ in range(max(1, retries + 1)):
            if tier == "local":
                out = _call_local(prompt, system, fmt_json, timeout_local, model, tag, engagement, job_id)
            elif tier == "free":
                out = _call_free(prompt, system, fmt_json, timeout_free, max_tokens, tag, engagement,
                                 job_id)
            else:
                out = None
            if out is None:
                break                         # ese tier no está disponible → siguiente tier
            try:
                val = validate(out)
            except Exception:
                val = None
            if val is not None:
                return val
        # agotó reintentos de este tier sin validar → siguiente tier
    return None


# ---------------- tareas cerradas (mismas firmas que ollama_client, drop-in) ----------------
def classify(text: str, labels: list[str]) -> Optional[str]:
    """Clasifica en UNA etiqueta del set dado. Valida que esté en el set."""
    lset = {l.lower(): l for l in labels}
    sysp = ("Sos un clasificador. Respondes UNICAMENTE con una de estas etiquetas exactas, "
            "sin explicar: " + ", ".join(labels))

    def v(out: str):
        t = out.strip().lower().strip(".\"' ")
        for k, orig in lset.items():
            if k in t:
                return orig
        return None
    return _run("classify", f"Texto:\n{text}\n\nEtiqueta:", v, system=sysp, tag="classify",
                max_tokens=32)


def summarize(text: str, max_words: int = 120, *, engagement: Optional[str] = None,
              job_id: Optional[str] = None) -> Optional[str]:
    """Resume en <= max_words. Valida longitud y que no venga vacío."""
    sysp = (f"Resumis en español, tecnico y conciso, en no mas de {max_words} palabras. "
            "Solo el resumen, sin preambulo.")

    def v(out: str):
        s = out.strip()
        if not s:
            return None
        words = s.split()
        if len(words) > max_words * 1.6:
            return " ".join(words[:max_words])
        return s
    return _run("summarize", f"Contenido:\n{text[:6000]}\n\nResumen:", v, system=sysp,
                tag="summarize", max_tokens=max(256, int(max_words * 3)),
                engagement=engagement, job_id=job_id)


def route_needs_claude(message: str) -> Optional[bool]:
    """Decide si el mensaje es trivial (apoyo) o necesita Claude. Conservador: ante duda True (Claude)."""
    sysp = ('Decidis si un mensaje del pentester requiere razonamiento/ataque (usa Claude) o es '
            'trivial/estado (local). Responde JSON: {"claude": true|false}. Ante la minima duda, true.')

    def v(out: str):
        m = re.search(r"\{.*\}", out, re.DOTALL)
        if not m:
            return None
        try:
            j = json.loads(m.group(0))
        except Exception:
            return None
        if "claude" in j and isinstance(j["claude"], bool):
            return j["claude"]
        return None
    return _run("route", f"Mensaje: {message}", v, fmt_json=True, tag="route", max_tokens=32)


def analyze(text: str, question: str, *, engagement: Optional[str] = None,
            job_id: Optional[str] = None) -> Optional[str]:
    """Lectura barata: dado un texto/archivo y una pregunta, devuelve lo relevante verbatim + resumen.
    Para offloadear la lectura pesada de Claude. None si ningún tier de apoyo sirvió."""
    sysp = ("Sos un asistente de lectura para pentesting. Te dan CONTENIDO (código/HTML/salida) y una "
            "PREGUNTA. Devolvés SOLO lo relevante: fragmentos VERBATIM (con nº de línea si aparece) y una "
            "línea de resumen al final. NO inventes ni interpretes de más. Si no hay nada relevante, "
            "respondé exactamente 'NADA RELEVANTE'.")

    def v(out: str):
        s = (out or "").strip()
        return s or None
    # input acotado (~12k chars) para que el modelo local no se pase del timeout; para free, timeout holgado.
    return _run("analyze", f"PREGUNTA: {question}\n\nCONTENIDO:\n{text[:12000]}\n\nRELEVANTE:", v,
                system=sysp, tag="analyze", timeout_local=200, timeout_free=120, max_tokens=2048,
                engagement=engagement, job_id=job_id)


def complete(prompt: str, system: Optional[str] = None, fmt_json: bool = False,
             model: Optional[str] = None, tag: str = "generate",
             timeout_s: Optional[int] = None) -> Optional[str]:
    """Generación cruda pública (p.ej. el LLM Judge). Devuelve el texto o None. El tag decide el ruteo
    (p.ej. tag='judge' usa el orden de la tarea judge)."""
    task = tag if tag in _DEFAULT_ROUTING else "generate"

    def v(out: str):
        s = (out or "").strip()
        if not s:
            return None
        if fmt_json:                       # si se pidió JSON, exigí JSON parseable: si una free devuelve
            try:                           # prosa, que NO valide y escale al siguiente tier (no al juez).
                json.loads(s)
            except Exception:
                m = re.search(r"\{.*\}", s, re.DOTALL)
                if not m:
                    return None
                try:
                    json.loads(m.group(0))
                except Exception:
                    return None
                return m.group(0)
        return s
    return _run(task, prompt, v, system=system, fmt_json=fmt_json, model=model, tag=tag,
                timeout_local=timeout_s, timeout_free=int(timeout_s or 90), max_tokens=1024)


def health() -> dict[str, Any]:
    """Estado combinado de la capa de apoyo (local + free) para el panel."""
    local_h: dict[str, Any] = {}
    free_h: dict[str, Any] = {}
    try:
        local_h = ollama_client.health()
    except Exception:
        local_h = {}
    try:
        free_h = free_api_client.health()
    except Exception:
        free_h = {}
    routing = {k: _order(k) for k in _DEFAULT_ROUTING}
    return {"local": local_h, "free": free_h, "routing": routing}
