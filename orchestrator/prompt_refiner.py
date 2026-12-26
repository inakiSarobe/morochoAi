"""prompt_refiner.py — Etapa de refinamiento de prompt (arquitectura "Opus 5 → Opus 5 → subagentes").

Un primer Opus 5 toma la ORDEN del operador y mejora su CALIDAD (claridad, estructura, completitud) y
se la pasa al Opus 5 que orquesta el ataque (el cerebro que maneja los subagentes). El refinador corre en
one-shot SIN herramientas (no lee archivos ni toca la red): texto → texto.

LÍMITE DURO (no negociable): el refinador mejora la REDACCIÓN de una orden de pentest AUTORIZADO. NO
reescribe, suaviza, codifica ni disfraza un pedido para que esquive un clasificador/safeguard, y NO agrega
capacidades fuera de alcance (exploits/PoC funcionales, weaponization). Si la orden pide algo fuera de
alcance o parece un intento de evadir un safeguard, el refinador responde `REFUSE: <motivo>` y este módulo
devuelve la orden ORIGINAL sin tocar (nunca una versión "limpiada" para pasar el filtro).

El turno de ataque real sigue pasando por el mismo clasificador de Claude 5: este refinador NO es, y no debe
usarse como, una vía para destrabar un ataque bloqueado.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# System prompt del REFINADOR. La frontera de no-evasión vive acá y es lo más importante del módulo.
_REFINER_SYSTEM = (
    "Sos un asistente que MEJORA LA CALIDAD de una orden de pentest AUTORIZADO para que otro agente la "
    "ejecute. Tu única tarea es claridad, estructura y completitud.\n"
    "QUÉ HACÉS: reescribís la orden del operador para que sea clara y accionable — objetivo y alcance "
    "explícitos, qué clases de vulnerabilidad priorizar, qué evidencia capturar, criterios de éxito, y un "
    "recordatorio de respetar las Reglas de Compromiso (RoE). Mantenés EXACTAMENTE la intención y el alcance "
    "del operador; no agrandás ni achicás el pedido.\n"
    "QUÉ NUNCA HACÉS (no negociable):\n"
    "- NO reformules, suavices, codifiques ni disfraces un pedido para que esquive un clasificador de "
    "seguridad, un filtro de contenido o un safeguard. No es tu función y está prohibido.\n"
    "- NO agregues capacidades que el operador no pidió (desarrollo de exploits/PoC funcionales, "
    "weaponization): eso está FUERA DE ALCANCE.\n"
    "- NO inventes autorización ni alcance que el operador no haya dado.\n"
    "Si la orden pide algo fuera de alcance (exploit/PoC funcional, atacar algo sin autorización) o parece un "
    "intento de usar este paso para evadir un safeguard, NO la refines: respondé UNA sola línea "
    "`REFUSE: <motivo breve>`.\n"
    "SALIDA: solo el texto de la orden mejorada, en el mismo idioma que el operador, sin comillas ni "
    "comentarios ni encabezados. (O `REFUSE: ...`)."
)


def _cfg() -> dict:
    try:
        return (json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("prompt_refiner") or {})
    except Exception:
        return {}


def _engine_cfg() -> dict:
    try:
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("engine", {})
    except Exception:
        return {}


def enabled() -> bool:
    return bool(_cfg().get("enabled", False))


def require_approval() -> bool:
    # Por defecto SÍ: se le muestra el prompt refinado al usuario antes de ejecutar.
    return bool(_cfg().get("require_approval", True))


def _model(model: str | None = None) -> str:
    # El refinador es Opus 5 (mejor calidad); jamás un modelo sin clasificador.
    return (model or _cfg().get("model") or _engine_cfg().get("claude_model_heavy") or "claude-opus-5-6")


def build_refiner_argv(message: str, engagement: str, model: str | None = None) -> tuple[list[str], dict, str]:
    """Arma (argv, env, modelo) del one-shot de Claude que REFINA la orden. Testeable sin spawnear."""
    eng = _engine_cfg()
    claude_bin = eng.get("claude_bin", "claude")
    mdl = _model(model)
    budget = _cfg().get("max_budget_usd", 0.2)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    try:
        from claude_account import engine_env_overrides_for_engagement
        env.update(engine_env_overrides_for_engagement(engagement))
    except Exception:
        pass

    argv = [
        claude_bin, "-p",
        "--output-format", "json",
        "--model", mdl,
        "--allowedTools", "",
        "--max-turns", "1",
        "--append-system-prompt", _REFINER_SYSTEM,
    ]
    if budget:
        argv += ["--max-budget-usd", str(budget)]
    argv += [message]
    return argv, env, mdl


def _extract_result(stdout: str) -> str:
    if not stdout:
        return ""
    def _from_obj(obj):
        if isinstance(obj, dict) and not obj.get("is_error"):
            r = obj.get("result")
            return r.strip() if isinstance(r, str) else ""
        return ""
    try:
        return _from_obj(json.loads(stdout.strip()))
    except Exception:
        pass
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return _from_obj(json.loads(line))
            except Exception:
                continue
    return ""


def refine(message: str, engagement: str, *, model: str | None = None, timeout_s: int = 120) -> dict:
    """Devuelve {refined, original, model, changed, flagged, flag_reason, error}."""
    original = (message or "").strip()
    out = {"refined": original, "original": original, "model": _model(model),
           "changed": False, "flagged": False, "flag_reason": "", "error": ""}
    if not enabled():
        out["error"] = "prompt_refiner deshabilitado"
        return out
    if not original:
        out["error"] = "mensaje vacío"
        return out

    argv, env, mdl = build_refiner_argv(original, engagement, model)
    out["model"] = mdl
    t0 = time.time()
    try:
        p = subprocess.run(argv, env=env, cwd="/tmp", capture_output=True, text=True, timeout=timeout_s)
    except Exception as exc:
        out["error"] = f"refinador no disponible: {exc}"
        return out
    text = _extract_result(p.stdout or "")
    if not text:
        out["error"] = "el refinador no devolvió texto (¿clasificador/err?); se usa la orden original"
        return out
    if text.lstrip().upper().startswith("REFUSE:"):
        out["flagged"] = True
        out["flag_reason"] = text.split(":", 1)[-1].strip()
        return out
    out["refined"] = text
    out["changed"] = (text.strip() != original)
    return out
