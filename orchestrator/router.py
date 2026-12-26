"""router.py — Orquestacion barata: elige agentes (RAG) y arma el plan del turno.

- Selecciona SOLO los agentes relevantes con el RAG router (agent_router) -> ahorra tokens.
- Elige modelo: 'heavy' (opus) si el turno pide razonamiento profundo/cadena de exploits;
  si no, el modelo por defecto (sonnet).
- Devuelve un plan que el web/claude_cmd traduce a la invocacion de Claude.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import agent_router

HEAVY_HINTS = ("cadena", "chain", "encadena", "bypass complejo", "razona", "analiza a fondo",
               "exploit chain", "escalar", "priv esc", "deep", "profundo", "arquitectura")

# Roster CORE que se garantiza SIEMPRE (aunque el mensaje sea terso tipo "Sigue" y el estado no matchee).
# Cubre el flujo típico: recon + superficie + lectura de código + razonamiento/encadenado + lógica.
# Así la delegación NO depende del prompt del operador: siempre hay a quién delegar.
DEFAULT_CORE = ["recon-agent", "attack-surface-agent", "js-analyzer", "source-audit-agent",
                "chain-builder", "businesslogic-agent"]
# Utilidades TRANSVERSALES: van en el roster de TODOS los ataques (Claude las puede usar siempre,
# no dependen de que el mensaje/estado matchee). automation-agent = forjar tools / matar bucles.
# planner-agent = el CEREBRO: el principal lo consulta primero y ejecuta el plan que devuelve (Opus 5).
ALWAYS_INCLUDE = ["planner-agent", "automation-agent"]
# Núcleo de RAZONAMIENTO: se GARANTIZA en turnos profundos (cuando el router elige opus). Antes estos
# casi nunca entraban al roster de 6 (sin signals), así que el pensamiento lateral / correlación /
# escepticismo quedaban desaprovechados justo en los turnos donde más valen.
REASONING_CORE = ["lateral-thinking-agent", "correlation-agent", "skeptic-agent"]


def select_agents(message: str, context_signal: str = "", k: int = 6,
                  min_agents: int = 4, reasoning: bool = False) -> list[dict[str, Any]]:
    """Roster de subagentes disponible SIEMPRE. Se elige por el ESTADO del engagement
    (recon/findings/memoria vía `context_signal`) + el mensaje — no solo por keywords del prompt del
    operador. `reasoning=True` (turno profundo) fuerza el núcleo de razonamiento (lateral/correlación/
    escéptico). Las utilidades de ALWAYS_INCLUDE van siempre; si queda corto, se completa con CORE."""
    idx = agent_router.load_index()
    agents = idx.get("agents", [])
    by_name = {a["name"]: a for a in agents}
    q_text = f"{message or ''} {context_signal or ''}".lower()
    q_tokens = agent_router.tokenize(q_text)

    ranked = []
    for ag in agents:
        sc = agent_router.score(ag, q_tokens, q_text)
        if sc > 0:
            ranked.append((sc, ag))
    ranked.sort(key=lambda x: x[0], reverse=True)
    score_map = {ag["name"]: round(sc, 1) for sc, ag in ranked}

    chosen: list[tuple[dict, float]] = []
    seen: set[str] = set()

    def _add(ag: dict | None, sc: float) -> None:
        if ag and ag["name"] not in seen:
            chosen.append((ag, sc))
            seen.add(ag["name"])

    # 1) utilidades transversales (reservan slot, con su score real si scoreó)
    for name in ALWAYS_INCLUDE:
        _add(by_name.get(name), score_map.get(name, 0.0))
    # 2) núcleo de razonamiento GARANTIZADO en turnos profundos (lateral/correlación/escéptico)
    if reasoning:
        for name in REASONING_CORE:
            _add(by_name.get(name), score_map.get(name, 0.0))
    # 3) top scored por estado/mensaje, hasta llenar k
    for sc, ag in ranked:
        if len(chosen) >= k:
            break
        _add(ag, round(sc, 1))
    # 4) fallback CORE para garantizar un mínimo (delegación siempre posible)
    for name in DEFAULT_CORE:
        if len(chosen) >= max(min_agents, len(ALWAYS_INCLUDE) + 1):
            break
        _add(by_name.get(name), 0.0)

    limit = max(k, len(ALWAYS_INCLUDE) + (len(REASONING_CORE) if reasoning else 0))
    out = []
    for ag, sc in chosen[:limit]:
        out.append({"agent": ag["name"], "file": ag["file"], "score": sc,
                    "why": ag["description"][:110]})
    return out


def choose_model(message: str, default: str, heavy: str) -> str:
    m = (message or "").lower()
    return heavy if any(h in m for h in HEAVY_HINTS) else default


def plan_turn(message: str, default_model: str, heavy_model: str, k: int = 6,
              context_signal: str = "") -> dict[str, Any]:
    model = choose_model(message, default_model, heavy_model)
    heavy = model == heavy_model
    # turno profundo: roster más amplio (deja lugar a especialistas además del núcleo de razonamiento)
    eff_k = max(k, 9) if heavy else k
    agents = select_agents(message, context_signal=context_signal, k=eff_k, reasoning=heavy)
    return {
        "agents": agents,
        "agent_files": [a["file"] for a in agents],
        "model": model,
    }
