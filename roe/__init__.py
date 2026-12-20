"""RoE — Reglas de Compromiso (Rules of Engagement) de RedTeamAI.

El pentester define, en la zona de configuracion, QUE puede y QUE NO puede hacer la IA:
  - scope autorizado (dominios/IPs/APIs/CIDR) + exclusiones,
  - categorias de ataque prohibidas (DDoS, cadena de suministro, destructivo, ...),
  - credenciales dadas (usuario/clave) que DEBE usar (sin crear cuentas ni brute force),
  - limites de estabilidad (RPS, concurrencia, no stress, no writes en prod),
  - reglas libres y recomendaciones de auditoria (pistas del pentester).

Este paquete es la fuente de verdad: `model` (carga/valida), `store` (persiste),
`guard` (hace cumplir mecanicamente) y `prompt` (lo traduce a reglas duras para Claude).
"""
from .model import RoE, load_roe, roe_from_dict, categories_catalog  # noqa: F401
