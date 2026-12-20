"""relay.py — Motor de relay multi-agente: los agentes se pasan trabajo entre sí.

DISEÑO
    En vez de UN claude -p monolítico que hace todo con curl, el relay corre una CADENA
    de agentes especializados. Cada agente puede llamar a la tool MCP `handoff` para pasar
    trabajo al siguiente especialista con contexto. El relay:

    1. Corre el agente principal (o el primer agente del plan)
    2. Al terminar, revisa si dejó handoffs pendientes en la DB
    3. Lanza al siguiente agente con el contexto del handoff
    4. Repite hasta que no haya más handoffs o se agote el presupuesto

    Comparte la MISMA memoria (kb_note/kb_search/recon/findings) entre todos los agentes
    del relay — así se comunican.

LÍMITES
    - max_hops: máximo de agentes en una cadena (default 6, evita loops)
    - budget_usd: tope de gasto total del relay (suma de todos los agentes)
    - Cada agente corre como un claude -p independiente (stateless entre sí)
    - La comunicación es vía: (a) handoffs en la DB y (b) memoria compartida (kb/recon/findings)
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from memory import store as mem_store


# ---- Handoff persistence ----

_HANDOFFS_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_handoffs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  job_id TEXT NOT NULL,
  ts REAL NOT NULL,
  from_agent TEXT NOT NULL,
  to_agent TEXT NOT NULL,
  priority TEXT DEFAULT 'normal',
  context TEXT,
  status TEXT DEFAULT 'pending',
  picked_by_job TEXT,
  completed_ts REAL
);
CREATE INDEX IF NOT EXISTS ix_agent_handoffs_eng ON agent_handoffs(engagement, status);
"""

_HANDOFFS_INITED = False


def _ensure_handoffs_table():
    global _HANDOFFS_INITED
    if _HANDOFFS_INITED:
        return
    with mem_store._conn() as c:
        c.executescript(_HANDOFFS_SCHEMA)
    _HANDOFFS_INITED = True


def create_handoff(engagement: str, job_id: str, from_agent: str, to_agent: str,
                   context: str, priority: str = "normal") -> int:
    """Agente `from_agent` pide que `to_agent` trabaje con `context`. Devuelve el handoff id."""
    _ensure_handoffs_table()
    with mem_store._conn() as c:
        cur = c.execute(
            "INSERT INTO agent_handoffs(engagement, job_id, ts, from_agent, to_agent, priority, context, status)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (engagement, job_id, time.time(), from_agent, to_agent, priority, context, "pending"))
        return cur.lastrowid


def pending_handoffs(engagement: str) -> list[dict]:
    """Devuelve los handoffs pendientes de un engagement, ordenados por prioridad y timestamp."""
    _ensure_handoffs_table()
    prio_order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
    with mem_store._conn() as c:
        rows = c.execute(
            "SELECT * FROM agent_handoffs WHERE engagement=? AND status='pending' ORDER BY ts",
            (engagement,)).fetchall()
    result = [dict(r) for r in rows]
    result.sort(key=lambda h: (prio_order.get(h.get("priority", "normal"), 2), h["ts"]))
    return result


def pick_handoff(handoff_id: int, job_id: str) -> None:
    """Marca un handoff como 'running' (lo tomó un job)."""
    _ensure_handoffs_table()
    with mem_store._conn() as c:
        c.execute("UPDATE agent_handoffs SET status='running', picked_by_job=? WHERE id=?",
                  (job_id, handoff_id))


def complete_handoff(handoff_id: int) -> None:
    """Marca un handoff como completado."""
    _ensure_handoffs_table()
    with mem_store._conn() as c:
        c.execute("UPDATE agent_handoffs SET status='completed', completed_ts=? WHERE id=?",
                  (time.time(), handoff_id))


def cancel_stale_handoffs(engagement: str) -> int:
    """Cancela handoffs que quedaron pending/running de corridas viejas (limpieza)."""
    _ensure_handoffs_table()
    with mem_store._conn() as c:
        cur = c.execute(
            "UPDATE agent_handoffs SET status='cancelled' WHERE engagement=? AND status IN ('pending','running')",
            (engagement,))
        return cur.rowcount


def handoff_chain(engagement: str, limit: int = 20) -> list[dict]:
    """Devuelve toda la cadena de handoffs de un engagement (para el UI/debug)."""
    _ensure_handoffs_table()
    with mem_store._conn() as c:
        rows = c.execute(
            "SELECT * FROM agent_handoffs WHERE engagement=? ORDER BY ts DESC LIMIT ?",
            (engagement, limit)).fetchall()
    return [dict(r) for r in rows]


# ---- Agent routing map ----

# Mapa de CLASE DE VULNERABILIDAD → agente especialista.
# Cuando un agente detecta una clase pero no es su especialidad, hace handoff al correcto.
VULN_CLASS_TO_AGENT = {
    # Web clásicas
    "idor": "idor-agent",
    "bola": "idor-agent",
    "sqli": "sqli-agent",
    "sql injection": "sqli-agent",
    "xss": "xss-agent",
    "cross-site scripting": "xss-agent",
    "ssrf": "ssrf-agent",
    "csrf": "csrf-agent",
    "lfi": "lfi-traversal-agent",
    "path traversal": "lfi-traversal-agent",
    "xxe": "xxe-agent",
    "ssti": "ssti-agent",
    "rce": "rce-cmdi-agent",
    "command injection": "rce-cmdi-agent",
    "nosqli": "nosqli-agent",
    "open redirect": "open-redirect-agent",
    "file upload": "upload-agent",
    "deserialization": "deserialization-agent",
    "cspt": "cspt-agent",
    "prototype pollution": "prototype-pollution-agent",
    # Auth/sesión
    "auth": "auth-agent",
    "authentication": "auth-agent",
    "jwt": "jwt-auth-agent",
    "oauth": "oauth-agent",
    "sso": "sso-agent",
    # Infra/proto
    "cors": "cors-agent",
    "race condition": "race-condition-agent",
    "toctou": "race-condition-agent",
    "request smuggling": "request-smuggling-agent",
    "cache poisoning": "cache-poisoning-agent",
    "subdomain takeover": "takeover-agent",
    # Especializados
    "api": "api-agent",
    "graphql": "graphql-agent",
    "secrets": "secrets-agent",
    "llm": "llm-agent",
    "cloud": "cloud-agent",
    "cicd": "cicd-agent",
    "crypto": "crypto-agent",
    "business logic": "businesslogic-agent",
    # Cadenas/análisis
    "chain": "chain-builder",
    "escalation": "chain-builder",
    # Post-ataque (Mantis-inspired)
    "threat model": "threat-model-agent",
    "threat-model": "threat-model-agent",
    "dedup": "dedup-agent",
    "deduplicate": "dedup-agent",
    "calibrate": "calibrate-agent",
    "calibration": "calibrate-agent",
    "reflect": "reflect-agent",
    "learning": "reflect-agent",
}

# Flujo DEFAULT cuando el operador pide un ataque genérico (sin clase específica):
# Recon → Surface → Hunt (el orquestador adapta según hallazgos)
DEFAULT_PIPELINE = [
    "recon-agent",           # 1. Descubrir superficie
    "threat-model-agent",    # 2. Mapear trust boundaries y STRIDE (antes de atacar)
    "attack-surface-agent",  # 3. Priorizar targets (con el threat model)
    "api-spec-agent",        # 4. Ingestar OpenAPI si hay
    # A partir de acá, el agente decide vía handoffs según lo que encuentra
]

# Flujo POST-ATAQUE: se invoca DESPUÉS de que los agentes de ataque terminan.
# El orquestador los corre en orden al final del relay si queda budget.
POST_ATTACK_PIPELINE = [
    "dedup-agent",           # 1. Limpiar duplicados antes de calibrar
    "calibrate-agent",       # 2. Re-puntuar con contexto completo
    "reflect-agent",         # 3. Extraer lecciones para futuros runs
    # El report-writer ya existe, se invoca por handoff desde calibrate/reflect
]


@dataclass
class RelayPlan:
    """Plan de un relay: la cadena de agentes que se van a correr."""
    engagement: str
    initial_message: str
    agents_run: list[str] = field(default_factory=list)
    handoffs_processed: list[int] = field(default_factory=list)
    total_cost_usd: float = 0.0
    max_hops: int = 6
    budget_usd: float = 8.0   # tope total del relay (todos los agentes sumados)
    started_ts: float = field(default_factory=time.time)

    def can_continue(self) -> bool:
        """¿El relay puede seguir corriendo agentes?"""
        if len(self.agents_run) >= self.max_hops:
            return False
        if self.total_cost_usd >= self.budget_usd:
            return False
        return True

    def summary(self) -> dict:
        return {
            "agents_run": self.agents_run,
            "handoffs_processed": self.handoffs_processed,
            "total_cost_usd": round(self.total_cost_usd, 4),
            "hops": len(self.agents_run),
            "max_hops": self.max_hops,
        }


def build_handoff_prompt(handoff: dict, engagement: str) -> str:
    """Arma el prompt para el agente que recibe un handoff (incluye contexto del agente anterior)."""
    from_agent = handoff.get("from_agent", "unknown")
    context = handoff.get("context", "")
    priority = handoff.get("priority", "normal")

    parts = [
        f"HANDOFF recibido de [{from_agent}] (prioridad: {priority}):",
        f"{context}",
        "",
        "INSTRUCCIONES DEL RELAY:",
        "- Sos parte de un EQUIPO de agentes especializados. Otro agente ya trabajó antes y te pasa este contexto.",
        "- Usá la memoria compartida (kb_search, kb_map) para ver todo lo que ya se descubrió.",
        "- Cuando termines tu parte, si hay trabajo para OTRO especialista, usá la tool `handoff` para pasárselo.",
        "- Si encontrás algo que NO es tu especialidad, hacé handoff al agente correcto (no lo hagas vos).",
        "- NO repitas trabajo que ya se hizo — leé el contexto y los findings previos.",
    ]
    return "\n".join(parts)


def next_agent_for_handoff(handoff: dict) -> str | None:
    """Determina qué agente debe procesar un handoff basado en el campo to_agent."""
    to = (handoff.get("to_agent") or "").strip().lower()
    if not to:
        return None
    # Si es un nombre de agente directo (ya viene resuelto)
    if "-agent" in to or to in ("chain-builder", "report-writer", "validator",
                                 "autopilot", "skeptic-agent", "correlation-agent",
                                 "dedup-agent", "calibrate-agent", "reflect-agent",
                                 "threat-model-agent"):
        return to
    # Si es una clase de vulnerabilidad, resolver al agente
    return VULN_CLASS_TO_AGENT.get(to)
