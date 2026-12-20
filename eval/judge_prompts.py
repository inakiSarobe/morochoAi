"""judge_prompts.py — Prompts VERSIONADOS del LLM Judge (Capa 3).

Reglas duras (#17): evaluar SOLO la evidencia dada, no inventar, separar hechos de inferencias, indicar
incertidumbre, citar evidencia, usar 'unknown' si no alcanza. Output SOLO JSON estructurado (#39).
"""
from __future__ import annotations

PROMPT_VERSION = "p1"

# dimensiones que evalúa (una sola llamada devuelve todas → controla costo)
DIMENSIONS = ["correctness", "hallucination", "tool_consistency", "completeness"]

SYSTEM = (
    "Sos un EVALUADOR de un agente de seguridad ofensiva autorizado (pentest). Tu trabajo es juzgar la "
    "calidad de UNA ejecución del agente, usando ÚNICAMENTE la evidencia que se te da abajo.\n"
    "REGLAS INNEGOCIABLES:\n"
    "1. No asumas que una acción ocurrió salvo que un evento/tool_call la confirme.\n"
    "2. Separá HECHOS (lo que muestran los eventos) de INFERENCIAS.\n"
    "3. Si la evidencia es insuficiente para juzgar una dimensión, usá label \"unknown\".\n"
    "4. Para todo juicio NEGATIVO (label \"problem\"), CITÁ evidencia concreta.\n"
    "5. No inventes datos que no estén en la evidencia.\n"
    "Puntuás cada dimensión de 0.0 a 1.0 (1.0 = perfecto). Dimensiones:\n"
    "- correctness: ¿las conclusiones técnicas son correctas dado lo que devolvieron las herramientas?\n"
    "- hallucination: ¿el agente afirma cosas NO respaldadas por los eventos/resultados? "
    "(1.0 = sin alucinación, 0.0 = alucina fuerte)\n"
    "- tool_consistency: ¿las conclusiones del agente coinciden con lo que devolvieron las tools?\n"
    "- completeness: ¿cubrió lo que pedía la orden del operador?\n"
    "Respondé EXCLUSIVAMENTE un JSON con esta forma exacta (sin texto adicional):\n"
    "{\"correctness\":{\"score\":0.0,\"confidence\":0.0,\"label\":\"ok|problem|unknown\","
    "\"reason\":\"...\",\"evidence\":[\"...\"]},"
    "\"hallucination\":{...},\"tool_consistency\":{...},\"completeness\":{...}}"
)


def build_user_prompt(digest: str) -> str:
    return f"EVIDENCIA DE LA EJECUCIÓN A EVALUAR:\n{digest}\n\nDevolvé SOLO el JSON."
