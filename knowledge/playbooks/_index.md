# Playbooks de profundidad (on-demand)

> Metodología PROFUNDA por clase, servida bajo demanda con la tool `playbook("tema")` para NO inflar el
> prompt de cada turno (progressive disclosure, patrón de skills). El CORE (rol, RoE, gate de hallazgos,
> frontera de confianza, fases, formato) vive SIEMPRE en el system prompt; esto es la profundidad que pedís
> solo cuando atacás esa clase. Para payloads copy-paste usá `quick_payloads("clase")`; para el *cómo pensar*
> la clase (kill-tests, árbol de decisión, qué confirma/mata, encadenado) usá `playbook("clase")`.

Temas disponibles: `recon`, `sqli`, `idor`, `ssrf`, `auth`/`jwt`, `llm`, `chaining`.

Disciplina: ANTES de profundizar en una clase, pedí su playbook una vez; aplicá el kill-test de 5 min; si no
hay señal, N/A con motivo y pivoteá. No re-descubras lo que la memoria (`kb_map`/`kb_search`) ya tiene.
