"""lab/ — Observabilidad y benchmark de RedTeamAI.

capture.py   → ingiere el I/O crudo (claude/tool/ollama) a la tabla iolog (grano fino).
analyzer.py  → sobre iolog: bucles, dónde se van los tokens, demoras, errores.
benchmark.py → corridas repetibles con historial + changelog (medir mejoras).
"""
