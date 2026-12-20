"""auth/ — Usuario único de morochoAi (SIN login) y aislamiento de datos por usuario.

NO toca el motor de Claude (`claude -p`) ni la lógica de pentest. Solo agrega, por ENCIMA:
  - store.py : el dueño (uid 1) / prompts / settings / engagements / API keys (misma redteamai.db).
  - scope.py : clave interna scopeada por user_id (prefijo u1- en engagements).
  - deps.py  : quién es el usuario del request (siempre el dueño; no hay sesiones ni cookies).
"""
