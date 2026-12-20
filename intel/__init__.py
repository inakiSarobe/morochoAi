"""intel — inteligencia de vulnerabilidades para morocho (CVE/EPSS/KEV) + mapeo MITRE ATT&CK.

Fuentes 100% GRATIS y sin API key (inspirado en el CVE MCP Server, pero NATIVO → todo el flujo pasa por
morocho, no por un MCP externo):
  - OSV (api.osv.dev)               → vulns conocidas por CVE o por paquete/versión (querybatch).
  - EPSS (api.first.org)            → probabilidad de explotación (0-1) → prioriza mejor que solo CVSS.
  - CISA KEV                        → set de CVEs EXPLOTADOS activamente (override duro de riesgo).

Todo es best-effort: si no hay red o una fuente falla, devuelve None/parcial y NUNCA rompe el pipeline.
Cache en disco (`data/intel_cache/`) con TTL para no golpear las APIs.
"""
from .cve import lookup, epss, in_kev, osv_by_cve, osv_batch, enrich_sbom, risk   # noqa: F401
from .attack import map_finding, technique_for                                    # noqa: F401
from .openapi import parse as openapi_parse, summarize as openapi_summarize        # noqa: F401
