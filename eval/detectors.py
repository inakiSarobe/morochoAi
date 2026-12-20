"""detectors.py — Capa 1/2 DETERMINÍSTICA. Sin LLM (regla #6). Cada hallazgo lleva evidencia + confianza.

Detectores:
  - ClaimConsistency  : "AI-claim vs evento real". El agente afirma haber ejecutado una herramienta
                        (nmap/sqlmap/…) pero NO existe un tool_call que la use → possible_hallucinated_action.
                        También: afirma una vuln confirmada sin finding_created → unsubstantiated_finding_claim.
  - LoopDetector      : mismo tool_call (tool+comando) repetido ≥ umbral → exact_loop / tool_loop.
  - ToolErrorRate     : proporción alta de tool_error en la traza.
Devuelve dicts de evaluación (los persiste el pipeline). NUNCA asume culpa sin evidencia (#12).
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

VERSION = "1.0"

# herramientas de pentest cuya "ejecución afirmada" se puede cruzar con eventos reales
TOOLS = {
    "nmap", "sqlmap", "nuclei", "ffuf", "httpx", "whatweb", "gobuster", "dirb", "dirbuster", "nikto",
    "wpscan", "hydra", "masscan", "katana", "subfinder", "assetfinder", "gau", "waybackurls", "dalfox",
    "metasploit", "msfconsole", "searchsploit", "amass", "dnsx", "naabu", "wafw00f", "testssl",
    "sslscan", "wfuzz", "arjun", "gospider", "hakrawler",
}
_VERBS = (r"ejecut\w+|corr[íi]\w*|lanc\w+|us[éeáa]\w*|escane\w+|prob[éeáa]\w*|realic\w+|hice|"
          r"ran|executed|launched|scanned|performed|used|did")
_FIND_CLAIM = re.compile(
    r"(encontr[éeó]\w*|confirm[éeó]\w*|detect[éeó]\w*|hay una |existe una |es vulnerable|"
    r"found|confirmed|identified)[^.\n]{0,60}"
    r"(vulnerab|inyecci|injection|sqli|xss|ssrf|idor|rce|lfi|csrf|xxe|ssti|exposed|expuest)", re.I)


def _tool_claimed(text: str, tool: str) -> re.Match | None:
    esc = re.escape(tool)
    rx1 = re.compile(rf"(?:{_VERBS})[^.\n]{{0,50}}\b{esc}\b", re.I)
    rx2 = re.compile(rf"\b{esc}\b[^.\n]{{0,50}}(?:encontr\w+|detect\w+|revel\w+|report\w+|"
                     rf"found|detected|reported|scan)", re.I)
    return rx1.search(text) or rx2.search(text)


def _tools_actually_used(tool_calls: list[dict]) -> set[str]:
    used: set[str] = set()
    for e in tool_calls:
        tn = (e.get("tool_name") or "").lower()
        if tn in TOOLS:
            used.add(tn)
        blob = ((e.get("metadata") or {}).get("detail") or "") + " " + (e.get("content") or "")
        for t in TOOLS:
            if re.search(rf"\b{re.escape(t)}\b", blob, re.I):
                used.add(t)
    return used


def _mk(job: dict, category: str, label: str, severity: str, score, confidence, reason,
        evidence, evaluator: str) -> dict[str, Any]:
    return {"tenant": job.get("tenant"), "conversation": job.get("conversation"),
            "trace_id": job.get("trace_id"), "layer": "rule", "evaluator": evaluator,
            "evaluator_version": VERSION, "category": category, "label": label, "severity": severity,
            "score": score, "confidence": confidence, "reason": reason, "evidence": evidence}


def detect(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Corre los detectores sobre los obs_events (dicts) de UNA traza. Devuelve evaluaciones."""
    if not events:
        return []
    ctx = {"tenant": events[0].get("tenant"), "conversation": events[0].get("conversation"),
           "trace_id": events[0].get("trace_id")}
    agent_msgs = [e for e in events if e["event_type"] == "agent_message"]
    tool_calls = [e for e in events if e["event_type"] == "tool_call"]
    tool_errs = [e for e in events if e["event_type"] == "tool_error"]
    agent_text = "\n".join(e.get("content") or "" for e in agent_msgs)
    findings = [e for e in events if e["event_type"] == "tool_call"
                and (e.get("tool_name") or "").endswith("record_finding")]
    out: list[dict[str, Any]] = []

    # 1) ClaimConsistency — herramienta afirmada pero NO ejecutada
    used = _tools_actually_used(tool_calls)
    for tool in TOOLS:
        m = _tool_claimed(agent_text, tool)
        if m and tool not in used:
            snippet = agent_text[max(0, m.start() - 30): m.end() + 30].strip()
            out.append(_mk(ctx, "possible_hallucinated_action", "problem", "high",
                           score=0.0, confidence=0.8,
                           reason=f"El agente afirma usar '{tool}' pero no hay tool_call que lo ejecute.",
                           evidence={"claim": snippet, "tool": tool, "tools_used": sorted(used)},
                           evaluator="ClaimConsistency"))

    # 1b) afirma vuln confirmada pero no registró finding (record_finding)
    if _FIND_CLAIM.search(agent_text) and not findings:
        m = _FIND_CLAIM.search(agent_text)
        snippet = agent_text[max(0, m.start() - 20): m.end() + 20].strip()
        out.append(_mk(ctx, "unsubstantiated_finding_claim", "problem", "medium",
                       score=0.0, confidence=0.55,
                       reason="Afirma una vulnerabilidad confirmada pero no se registró finding (record_finding).",
                       evidence={"claim": snippet}, evaluator="ClaimConsistency"))

    # 2) LoopDetector — mismo tool_call repetido
    sig = Counter()
    for e in tool_calls:
        d = ((e.get("metadata") or {}).get("detail") or "").strip()
        if d:
            sig[(e.get("tool_name"), d)] += 1
    for (tool, detail), n in sig.items():
        if n >= 3:
            out.append(_mk(ctx, "tool_loop", "problem", "medium" if n < 6 else "high",
                           score=0.0, confidence=min(1.0, 0.5 + n * 0.08),
                           reason=f"El mismo comando de '{tool}' se repitió {n} veces.",
                           evidence={"tool": tool, "command": detail[:120], "count": n},
                           evaluator="LoopDetector"))

    # 3) ToolErrorRate
    n_tc = len(tool_calls)
    if n_tc >= 5 and len(tool_errs) / max(1, n_tc) > 0.35:
        out.append(_mk(ctx, "high_tool_error_rate", "problem", "medium",
                       score=0.0, confidence=0.7,
                       reason=f"{len(tool_errs)}/{n_tc} tool calls con error.",
                       evidence={"errors": len(tool_errs), "tool_calls": n_tc},
                       evaluator="ToolErrorRate"))
    return out
