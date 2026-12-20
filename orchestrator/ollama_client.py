"""ollama_client.py — IA local (Ollama) para tareas CERRADAS con guard de validacion.

FILOSOFIA (pedido del pentester): la IA local SOLO hace lo que puede al 100%
(clasificar, resumir, rutear, extraer JSON). Cada salida pasa por un validador; si NO valida,
la funcion devuelve None y el llamador cae a Claude. La IA local NUNCA decide ataques.

Sin dependencias extra: usa urllib (stdlib) contra /api/generate.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import rtai_common  # noqa: E402


def _cfg() -> dict:
    """Config de IA local: base de config.json + lo que el usuario haya editado en el panel (DB)."""
    try:
        cfg = dict(json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("local_ai", {}))
    except Exception:
        cfg = {}
    try:  # overrides del dueño (model/num_ctx/timeout_s), si editó algo en el panel
        from auth import store as _auth
        cfg.update(_auth.local_ai_overrides())
    except Exception:
        pass
    return cfg


def _enabled() -> bool:
    """Interruptor efectivo: el toggle del panel (DB) manda; si no se tocó, vale config.json."""
    cfg_default = True
    try:
        cfg_default = bool(json.loads(
            (ROOT / "config.json").read_text(encoding="utf-8")).get("local_ai", {}).get("enabled", True))
    except Exception:
        pass
    try:
        from auth import store as _auth
        return _auth.local_ai_enabled(default=cfg_default)
    except Exception:
        return cfg_default


def available() -> bool:
    if not _enabled():
        return False
    try:
        url = rtai_common.ollama_url() + "/api/tags"
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def _log_io(tag: str, model: str, system: str | None, prompt: str, resp: str | None,
            dur_ms: int, pe: int | None, ce: int | None, is_error: bool,
            engagement: str | None, job_id: str | None) -> None:
    """Guarda en iolog lo que RECIBE y lo que RESPONDE ollama (para el análisis de dónde se va el
    tiempo/tokens). Nunca rompe el flujo si falla."""
    try:
        from memory import store  # import diferido: evita ciclos en el arranque
        full_in = ((system + "\n\n") if system else "") + (prompt or "")
        store.log_io("ollama", "in", tag, job_id=job_id, engagement=engagement, model=model,
                     detail=(system or "")[:120], content=full_in,
                     approx_tokens=pe, duration_ms=dur_ms)
        store.log_io("ollama", "out", tag, job_id=job_id, engagement=engagement, model=model,
                     content=(resp if resp is not None else ""),
                     approx_tokens=ce, duration_ms=dur_ms, is_error=is_error)
    except Exception:
        pass


def _raw_generate(prompt: str, system: str | None = None, model: str | None = None,
                  fmt_json: bool = False, *, tag: str = "generate", timeout_s: int | None = None,
                  engagement: str | None = None, job_id: str | None = None) -> Optional[str]:
    if not _enabled():
        return None
    cfg = _cfg()
    mdl = model or cfg.get("model", "qwen3:8b")
    body: dict[str, Any] = {
        "model": mdl,
        "prompt": prompt,
        "stream": False,
        "think": False,   # qwen3: sin modo pensamiento (queremos la respuesta directa, más barato/rápido)
        "options": {"temperature": 0.1, "num_ctx": int(cfg.get("num_ctx", 8192))},
    }
    if system:
        body["system"] = system
    if fmt_json:
        body["format"] = "json"
    t0 = time.time()
    resp: Optional[str] = None
    pe = ce = None
    is_error = False
    try:
        req = urllib.request.Request(
            rtai_common.ollama_url() + "/api/generate",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=int(timeout_s or cfg.get("timeout_s", 120))) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
            raw = data.get("response", "") or ""
            # qwen3 a veces mete <think>...</think> aunque pidamos think:false → lo sacamos
            resp = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
            pe = data.get("prompt_eval_count")   # tokens REALES de entrada (los cuenta ollama)
            ce = data.get("eval_count")          # tokens REALES de salida
    except Exception as exc:
        is_error = True
        resp = f"[ollama error] {exc}"
        dur = int((time.time() - t0) * 1000)
        _log_io(tag, mdl, system, prompt, resp, dur, pe, ce, True, engagement, job_id)
        return None
    dur = int((time.time() - t0) * 1000)
    _log_io(tag, mdl, system, prompt, resp, dur, pe, ce, is_error, engagement, job_id)
    return resp


def guarded(prompt: str, validate: Callable[[str], Any], system: str | None = None,
            model: str | None = None, fmt_json: bool = False, retries: int = 1, *,
            tag: str = "generate", timeout_s: int | None = None,
            engagement: str | None = None, job_id: str | None = None) -> Any:
    """Genera y valida. Devuelve el valor validado o None (para caer a Claude)."""
    for _ in range(max(1, retries + 1)):
        out = _raw_generate(prompt, system=system, model=model, fmt_json=fmt_json,
                            tag=tag, timeout_s=timeout_s, engagement=engagement, job_id=job_id)
        if out is None:
            return None
        try:
            val = validate(out)
        except Exception:
            val = None
        if val is not None:
            return val
    return None


# ---------------- tareas cerradas de alto acierto ----------------
def classify(text: str, labels: list[str]) -> Optional[str]:
    """Clasifica en UNA etiqueta del set dado. Valida que este en el set."""
    lset = {l.lower(): l for l in labels}
    sys = ("Sos un clasificador. Respondes UNICAMENTE con una de estas etiquetas exactas, "
           "sin explicar: " + ", ".join(labels))
    def v(out: str):
        t = out.strip().lower().strip(".\"' ")
        for k, orig in lset.items():
            if k in t:
                return orig
        return None
    return guarded(f"Texto:\n{text}\n\nEtiqueta:", v, system=sys, tag="classify")


def summarize(text: str, max_words: int = 120, *, engagement: str | None = None,
              job_id: str | None = None) -> Optional[str]:
    """Resume en <= max_words. Valida longitud y que no venga vacio ni sea copia total."""
    sys = (f"Resumis en español, tecnico y conciso, en no mas de {max_words} palabras. "
           "Solo el resumen, sin preambulo.")
    def v(out: str):
        s = out.strip()
        if not s:
            return None
        words = s.split()
        if len(words) > max_words * 1.6:
            return " ".join(words[:max_words])
        return s
    return guarded(f"Contenido:\n{text[:6000]}\n\nResumen:", v, system=sys,
                   tag="summarize", engagement=engagement, job_id=job_id)


def route_needs_claude(message: str) -> Optional[bool]:
    """Decide si el mensaje es trivial (lo puede responder la IA local) o necesita Claude.

    Conservador: ante duda -> True (Claude). Valida a booleano estricto.
    """
    sys = ('Decidis si un mensaje del pentester requiere razonamiento/ataque (usa Claude) o es '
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
    return guarded(f"Mensaje: {message}", v, fmt_json=True, tag="route")


def analyze(text: str, question: str, *, engagement: str | None = None,
            job_id: str | None = None) -> Optional[str]:
    """Lectura barata con el modelo LOCAL: dado un texto/archivo y una pregunta, devuelve las
    partes relevantes verbatim + un resumen corto. Para offloadear la lectura pesada de Claude.
    Devuelve None si el local no está disponible o no valida (el llamador cae a leer con grep)."""
    sys = ("Sos un asistente de lectura para pentesting. Te dan CONTENIDO (código/HTML/salida) y una "
           "PREGUNTA. Devolvés SOLO lo relevante: fragmentos VERBATIM (con nº de línea si aparece) y una "
           "línea de resumen al final. NO inventes ni interpretes de más. Si no hay nada relevante, "
           "respondé exactamente 'NADA RELEVANTE'.")

    def v(out: str):
        s = (out or "").strip()
        return s or None
    # input ACOTADO (~12k chars) para que qwen3:8b en la 1060 no se pase del timeout (era ~127s con 24k);
    # timeout generoso (200s) como red por si igual tarda. El _kw_prefilter ya dejó lo relevante.
    return guarded(f"PREGUNTA: {question}\n\nCONTENIDO:\n{text[:12000]}\n\nRELEVANTE:",
                   v, system=sys, tag="analyze", timeout_s=200, engagement=engagement, job_id=job_id)


def complete(prompt: str, system: str | None = None, fmt_json: bool = False,
             model: str | None = None, tag: str = "generate",
             timeout_s: int | None = None) -> Optional[str]:
    """Generación cruda pública (para el LLM Judge). Devuelve el texto o None. Queda registrada en iolog
    (self-observability: tag='judge')."""
    return _raw_generate(prompt, system=system, model=model, fmt_json=fmt_json,
                         tag=tag, timeout_s=timeout_s)


def health() -> dict[str, Any]:
    cfg = _cfg()
    return {"enabled": _enabled(), "up": available(),
            "model": cfg.get("model", "qwen3:8b"), "url": rtai_common.ollama_url(),
            "num_ctx": int(cfg.get("num_ctx", 8192)), "timeout_s": int(cfg.get("timeout_s", 120))}
