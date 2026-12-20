"""
claude_parser.py — Traduce el stream-json de Claude a eventos tipados de PASS.

QUÉ HACE
    `parse_claude_line(raw_line)` recibe UNA línea del `claude -p --output-format stream-json`
    y devuelve una lista de `Event` (0, 1 o varios). Es una función PURA (sin efectos), fácil de
    testear: le das una línea JSON de Claude y verificás qué eventos produce.

POR QUÉ IMPORTA (lección de H1)
    En H1 el servidor renderizaba el stream a TEXTO y el frontend intentaba re-parsear ese texto
    → se rompía. Acá convertimos el JSON de Claude en eventos ESTRUCTURADOS una sola vez, y el
    frontend los consume tal cual. Nunca "texto renderizado que hay que volver a parsear".

MAPEO (stream-json de Claude -> eventos PASS)
    system/init                        -> status(running) informativo (sesión iniciada)
    assistant .content[].text          -> ai_token(agent='claude', text)   (+ extrae marcadores de fase)
    assistant .content[].tool_use      -> tool(name, action='start', detail)
    user .content[].tool_result        -> tool(name?, action='output', partial=texto)
    result                             -> status('success'|'failed') con uso/costo en extra
    rate_limit_event (status rechazado)-> error("límite de uso…")

MARCADORES DE FASE
    El comando /pass puede emitir en su texto un marcador para mover la barra de etapas:
        [[PASS_PHASE:scan:active]]   (name, status)
    Este parser los detecta, emite un evento `phase` y los QUITA del texto visible.
"""

from __future__ import annotations

import re
import json

from bridge import events
from bridge.events import Event

# Marcadores que /redteam puede imprimir en su texto:
#  - fase (mueve la barra de etapas):   [[RT_PHASE:recon:active]]  /  [[RT_PHASE:scan:success]]
#  - hallazgo (se guarda como finding):  [[RT_FINDING:high:SQL Injection en /login]]
_PHASE_MARKER = re.compile(r"\[\[RT_PHASE:([a-zA-Z_]+):([a-zA-Z_]+)\]\]")
_FINDING_MARKER = re.compile(r"\[\[RT_FINDING:([a-zA-Z]+):([^\]]+)\]\]")

# Claude Code, al topar la suscripción, imprime frases como "Claude AI usage limit reached|<epoch>" o
# "You've hit your session limit · resets 1:40am (UTC)". Las detectamos para mostrar UNA tarjeta propia
# (con el reinicio) en vez del texto crudo en inglés repetido.
_USAGE_LIMIT_RE = re.compile(
    r"(?:usage|session)\s+limit\s+reached|hit\s+your\s+(?:usage|session)\s+limit|l[íi]mite\s+de\s+uso",
    re.I)
_RESET_EPOCH_RE = re.compile(r"(?:reached|resets?)\s*[|:]?\s*(\d{9,13})", re.I)
_RESET_CLOCK_RE = re.compile(
    r"resets?\s+(?:at\s+)?(\d{1,2}(?::\d{2})?\s*(?:am|pm)?)\s*\(?\s*([A-Za-z][\w/+-]*)?\s*\)?", re.I)

# Mensaje propio (en español, amable). Mantiene la subcadena "límite de uso" a propósito:
# el backend detecta el fallo por límite buscando justamente ese texto (app._is_usage_limit_failure).
_USAGE_LIMIT_MSG = "Llegaste al límite de uso por ahora (no es un problema de conexión)."


def _clock_to_epoch(clock: str, tzname: str | None) -> int | None:
    """Convierte '1:40am' (+ tz, hoy UTC) al epoch de su PRÓXIMA ocurrencia. Best-effort."""
    import datetime
    try:
        s = (clock or "").strip().lower().replace(" ", "")
        ampm = None
        if s.endswith("am"):
            ampm, s = "am", s[:-2]
        elif s.endswith("pm"):
            ampm, s = "pm", s[:-2]
        if ":" in s:
            hh, mm = s.split(":", 1)
            hh, mm = int(hh), int(mm)
        else:
            hh, mm = int(s), 0
        if ampm == "pm" and hh != 12:
            hh += 12
        if ampm == "am" and hh == 12:
            hh = 0
        tz = datetime.timezone.utc              # las frases de sesión vienen en UTC
        now = datetime.datetime.now(tz)
        target = now.replace(hour=hh % 24, minute=mm % 60, second=0, microsecond=0)
        if target <= now:
            target += datetime.timedelta(days=1)
        return int(target.timestamp())
    except Exception:
        return None


def _detect_usage_limit(text: str) -> tuple[bool, int | None, str]:
    """Si el texto anuncia límite de uso/sesión, devuelve (True, epoch_de_reinicio|None, texto_reinicio)."""
    if not text or not _USAGE_LIMIT_RE.search(text):
        return False, None, ""
    epoch: int | None = None
    clock_text = ""
    m = _RESET_EPOCH_RE.search(text)
    if m:
        try:
            epoch = int(m.group(1))
            if epoch > 1_000_000_000_000:       # venía en ms
                epoch //= 1000
        except Exception:
            epoch = None
    m2 = _RESET_CLOCK_RE.search(text)
    if m2:
        clock_text = (m2.group(1).strip() + ((" " + m2.group(2)) if m2.group(2) else "")).strip()
        if epoch is None:
            epoch = _clock_to_epoch(m2.group(1), m2.group(2))
    return True, epoch, clock_text


def _tool_detail(name: str, tinput: dict) -> str | None:
    """Detalle legible de una herramienta (lo que se ve al expandir el bloque en la consola).
    Antes solo miraba command/file_path/pattern → herramientas como ToolSearch/WebFetch quedaban VACÍAS.
    Ahora también toma query/url/prompt/description para que NUNCA aparezca un bloque sin contenido."""
    if name == "Task":                       # delegación a subagente → mostramos el especialista
        return tinput.get("subagent_type") or tinput.get("description")
    for k in ("command", "file_path", "pattern", "query", "url", "prompt", "description", "path"):
        v = tinput.get(k)
        if v:
            v = str(v).strip().replace("\n", " ")
            return (v[:200] + "…") if len(v) > 200 else v
    return None


def _extract_markers(text: str) -> tuple[str, list[Event]]:
    """
    Extrae los marcadores (fase y hallazgo) de un texto. Devuelve (texto_sin_marcadores, [eventos]).
    Los marcadores se ELIMINAN del texto visible: se convierten en eventos estructurados.
    """
    out: list[Event] = []

    def _cap_phase(match: re.Match) -> str:
        out.append(events.phase(match.group(1).lower(), match.group(2).lower()))
        return ""

    def _cap_finding(match: re.Match) -> str:
        severity = match.group(1).lower()
        title = match.group(2).strip()
        out.append(events.result({"severity": severity, "title": title, "source": "claude"}))
        return ""

    cleaned = _PHASE_MARKER.sub(_cap_phase, text)
    cleaned = _FINDING_MARKER.sub(_cap_finding, cleaned)
    return cleaned, out


def parse_claude_line(raw_line: str) -> list[Event]:
    """
    Convierte una línea del stream-json de Claude en 0..N eventos de PASS.
    Las líneas que no son JSON (ruido de shell, etc.) se ignoran (devuelve []).
    """
    line = raw_line.strip()
    if not line.startswith("{"):
        return []
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return []

    etype = obj.get("type")
    out: list[Event] = []

    # 1) Inicio de sesión de Claude → status informativo.
    if etype == "system" and obj.get("subtype") == "init":
        out.append(events.status("running", extra={"claude_session": obj.get("session_id")}))
        return out

    # 2) Mensaje del asistente: texto (ai_token) y/o uso de herramienta (tool start).
    if etype == "assistant":
        msg = obj.get("message") or {}
        model = msg.get("model")                       # el modelo que genera ESTE mensaje (en vivo)
        content = msg.get("content") or []
        for part in content:
            if not isinstance(part, dict):
                continue
            ptype = part.get("type")
            if ptype == "text" and part.get("text"):
                cleaned, marker_events = _extract_markers(part["text"])
                out.extend(marker_events)  # fases (mueven la barra) + hallazgos (se guardan)
                is_limit, reset, reset_txt = _detect_usage_limit(cleaned)
                if is_limit:
                    # No mostramos el texto crudo en inglés (que además se repite): NUESTRA tarjeta.
                    out.append(events.error(_USAGE_LIMIT_MSG,
                                            extra={"kind": "usage_limit", "resets_at": reset,
                                                   "resets_text": reset_txt}))
                elif cleaned.strip():
                    out.append(events.ai_token(agent="claude", text=cleaned, model=model))
            elif ptype == "tool_use":
                name = part.get("name") or "herramienta"
                tinput = part.get("input") or {}
                # Para Task (delegación a subagente), el detalle es el subagente → así el front sabe
                # qué especialista corre y muestra su modelo en vivo.
                out.append(events.tool(name=name, action="start", detail=_tool_detail(name, tinput)))
        return out

    # 3) Resultado de una herramienta (viene como mensaje 'user' con tool_result).
    if etype == "user":
        content = (obj.get("message") or {}).get("content") or []
        for part in content:
            if isinstance(part, dict) and part.get("type") == "tool_result":
                text = part.get("content")
                if isinstance(text, list):  # a veces es una lista de bloques
                    text = " ".join(b.get("text", "") for b in text if isinstance(b, dict))
                partial = (text or "").strip()
                if partial:
                    # Recortamos para no inundar el stream con salidas enormes.
                    if len(partial) > 2000:
                        partial = partial[:2000] + "…"
                    out.append(events.tool(name="tool", action="output", partial=partial))
        return out

    # 4) Resultado final del turno → status success/failed con métricas (costo, tiempo, tokens).
    if etype == "result":
        is_error = bool(obj.get("is_error"))
        # El límite de uso puede llegar también acá (subtype/result/error en texto). Si aparece,
        # emitimos NUESTRA tarjeta (el frontend deduplica y muestra una sola por turno).
        blob = " ".join(str(obj.get(k) or "") for k in ("result", "error", "subtype"))
        is_limit, reset, reset_txt = _detect_usage_limit(blob)
        if is_limit:
            out.append(events.error(_USAGE_LIMIT_MSG,
                                    extra={"kind": "usage_limit", "resets_at": reset,
                                           "resets_text": reset_txt}))
        usage = obj.get("usage") or {}
        extra = {
            "cost_usd": obj.get("total_cost_usd"),
            "duration_ms": obj.get("duration_ms"),
            "num_turns": obj.get("num_turns"),
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
            "cache_read_tokens": usage.get("cache_read_input_tokens"),
            "cache_creation_tokens": usage.get("cache_creation_input_tokens"),
        }
        out.append(events.status("failed" if is_error else "success", extra=extra))
        return out

    # 5) Evento de rate limit: sólo nos importa cuando REALMENTE bloquea (status != allowed).
    if etype == "rate_limit_event":
        info = obj.get("rate_limit_info") or {}
        st = str(info.get("status") or "")
        if "reject" in st or "block" in st or st == "exhausted":
            # Si el proveedor manda el momento de reinicio, lo pasamos (el front lo convierte a "en X").
            reset = (info.get("resetsAt") or info.get("resets_at") or info.get("reset_at")
                     or info.get("resetTime") or info.get("retryAfter") or info.get("retry_after"))
            out.append(events.error(
                _USAGE_LIMIT_MSG,
                extra={"kind": "usage_limit", "resets_at": reset},
            ))
        return out

    return out
