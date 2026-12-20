"""
events.py — El contrato de eventos en tiempo real (bridge -> backend -> frontend).

QUÉ ES
    Define el ÚNICO formato de los eventos que viajan por SSE mientras trabajan las dos IA.
    El frontend pinta cada evento según su `type` (ver docs/REALTIME.md). Todo es JSON tipado
    de punta a punta: el bridge NUNCA "renderiza a texto" lo que el frontend necesita estructurado
    (esa fue la causa del bug del chat de H1).

TIPOS DE EVENTO
    ai_token  → fragmento de texto que una IA está generando (agent: 'local' | 'claude').
    phase     → transición de etapa (phase: recon/scan/…, status: active/success/error) → barra.
    tool      → uso de herramienta (name, action: start/output/end, detail, partial=log parcial).
    memory    → actividad de la IA local (action: recall/compress/store).
    status    → estado del job (status: queued/running/success/failed/cancelled).
    result    → hallazgo estructurado (finding).
    error     → algo falló (message) — ej. rate limit rechazado.
    heartbeat → latido para mantener viva la conexión SSE.

DEDUP
    Cada evento lleva un `id` único (uuid). El frontend deduplica por `id` al reconectar/reenviar.
"""

from __future__ import annotations

import uuid
import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel

EventType = Literal[
    "ai_token", "phase", "tool", "memory", "status", "result", "error", "heartbeat"
]


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Event(BaseModel):
    """
    Un evento del stream. Los campos son opcionales y sólo se llenan los que aplican al `type`
    (por eso al serializar excluimos los None: el JSON queda compacto y claro).
    """

    id: str
    ts: str
    type: EventType

    # ai_token
    agent: Optional[str] = None          # 'local' | 'claude'
    text: Optional[str] = None
    model: Optional[str] = None          # modelo que genera ESTE fragmento (para mostrar la versión en vivo)

    # phase
    phase: Optional[str] = None          # recon | scan | enum | validate | exploit | report
    # status  (reutilizado por 'phase' y por 'status')
    status: Optional[str] = None

    # tool
    tool: Optional[str] = None           # nombre de la herramienta
    action: Optional[str] = None         # start | output | end
    detail: Optional[str] = None
    partial: Optional[str] = None        # fragmento de log (modo detallado)

    # memory
    mem_action: Optional[str] = None     # recall | compress | store

    # result / error / status
    finding: Optional[dict[str, Any]] = None
    message: Optional[str] = None
    job_id: Optional[str] = None
    extra: Optional[dict[str, Any]] = None

    def to_wire(self) -> dict[str, Any]:
        """Diccionario compacto (sin Nones) listo para mandar por SSE."""
        return self.model_dump(exclude_none=True)


# --------------------------------------------------------------------------------------
# Fábricas: crear eventos de forma clara y consistente (id + ts automáticos).
# --------------------------------------------------------------------------------------
def _mk(type_: EventType, **fields: Any) -> Event:
    return Event(id=str(uuid.uuid4()), ts=_now_iso(), type=type_, **fields)


def ai_token(agent: str, text: str, model: str | None = None) -> Event:
    """Fragmento de texto de una IA mientras lo genera. `model` = el modelo que lo está generando
    (para mostrar en vivo qué versión trabaja en el momento)."""
    return _mk("ai_token", agent=agent, text=text, model=model)


def phase(name: str, status: str) -> Event:
    """Transición de etapa (pinta la barra de progreso)."""
    return _mk("phase", phase=name, status=status)


def tool(name: str, action: str, detail: str | None = None, partial: str | None = None) -> Event:
    """Actividad de una herramienta (start/output/end) + log parcial opcional."""
    return _mk("tool", tool=name, action=action, detail=detail, partial=partial)


def memory(action: str, detail: str | None = None) -> Event:
    """Actividad de la IA local (recall/compress/store)."""
    return _mk("memory", mem_action=action, detail=detail)


def status(state: str, job_id: str | None = None, extra: dict[str, Any] | None = None) -> Event:
    """Estado del job (queued/running/success/failed/cancelled)."""
    return _mk("status", status=state, job_id=job_id, extra=extra)


def result(finding: dict[str, Any]) -> Event:
    """Hallazgo estructurado."""
    return _mk("result", finding=finding)


def error(message: str, extra: dict[str, Any] | None = None) -> Event:
    """Algo falló (ej. rate limit rechazado, proceso caído). `extra` opcional lleva datos
    estructurados para que el frontend arme una tarjeta rica (ej. {'kind':'usage_limit','resets_at':...})."""
    return _mk("error", message=message, extra=extra)


def heartbeat() -> Event:
    """Latido para mantener viva la conexión SSE (no representa trabajo real)."""
    return _mk("heartbeat")
