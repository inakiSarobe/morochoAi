# Playbook — Encadenado (de bug chico a impacto grande)

Un primitivo suelto es de bajo valor. El valor está en la CADENA hasta un objetivo de alto impacto (ATO,
priv-esc, RCE, acceso cruzado masivo). Esto es lo que diferencia un reporte bueno de una lista de ruiditos.

## Método
1. A medida que confirmás algo, registrá la relación en el grafo:
   `graph_link(src, relation, dst, evidence)` con nodos `tipo:clave`
   (`finding:idor`, `token:reset-abc`, `user:userB`, `role:admin`, `endpoint:/api/orders/{id}`, `secret:aws-key`).
   Relaciones: exposes, leaks, authenticates_as, grants, reaches, pivots_to, enables, chains_to.
2. Antes de reportar un bug bajo suelto, buscá si pivotea:
   `graph_paths(target="role:admin")` (o `token`/`credential`). Si hay cadena, reportá la CADENA.
3. Antes del reporte final: `graph_summary()` para mostrar RUTAS de ataque, no hallazgos aislados.

## Cadenas típicas
- IDOR sobre token de reset → ATO de otra cuenta.
- SSRF → metadata cloud → credenciales IAM → acceso a infra.
- Injection → lectura de config → secreto/API key → acceso a servicio interno.
- Output de IA renderizado → XSS → robo de sesión → ATO.
- Secret en JS/código → autenticación a API interna.

## Handoff
Cuando el primitivo lo encontró otro especialista y pivotea, pasá a `chain-builder`
(`handoff(to_agent="chain-builder", context="...", priority="high")`) en vez de reportar suelto.
Pedile a `skeptic-agent` que valide el impacto antes de registrar un finding crítico.
