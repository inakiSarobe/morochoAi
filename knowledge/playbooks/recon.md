# Playbook — Recon (superficie en 5 min)

Objetivo: mapear la SUPERFICIE alcanzable por un atacante remoto, barato y en paralelo, y guardarlo en
`kb_note` para que los próximos turnos no re-descubran.

## Kill-first (paralelo, 1 turno)
- Archivos expuestos: `/.git/config`, `/.env`, `/robots.txt`, `/sitemap.xml`, `/swagger.json`,
  `/openapi.json`, `/.well-known/`, backups (`.bak`, `~`, `.old`).
- Headers + fingerprint: `sh("curl -sI https://T", focus="server|x-powered|set-cookie|csp|hsts")`.
- Tech/versión: whatweb/httpx; detectá framework → después `exploit_lookup(tech, version)`.
- Auth surface: dónde se loguea, cómo mantiene sesión (cookie/JWT/oauth), registro abierto.
- CORS: `sh("curl -sI -H 'Origin: https://evil.com' https://T", focus="access-control")`.

## Qué guardar (kb_note)
- `kind=surface` cada endpoint/param interesante; `kind=auth` el modelo de sesión; `kind=tech` stack+versión;
  `kind=endpoint` rutas con parámetros que tocan datos. Si hay un OpenAPI → `openapi_endpoints(<texto>)`.

## Priorización
Un sink peligroso importa si es ALCANZABLE: priorizá endpoints que reciben input remoto (rutas con params,
APIs, upload, búsqueda, redirecciones). Lo que no recibe input externo es ruido.

## Decisión
Con la superficie mapeada → para cada superficie, `playbook(clase)` + delegá al especialista. No gastes más
de ~2 turnos en recon puro: la REGLA #1 es atacar rápido.
