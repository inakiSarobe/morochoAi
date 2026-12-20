"""
bridge — Motor de ejecución y streaming de PASS (paquete independiente, ver ADR 0002).

Exporta lo principal para que el backend lo use sin conocer la estructura interna:
    from bridge import BridgeManager, events, parse_claude_line
"""

from bridge.bridgepass import BridgeManager, Job, TERMINAL_STATES
from bridge.claude_parser import parse_claude_line
from bridge import events

__all__ = ["BridgeManager", "Job", "TERMINAL_STATES", "parse_claude_line", "events"]
