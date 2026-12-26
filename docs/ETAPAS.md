# Las dos etapas de morochoAi: CI/CD (defensivo) y Pentest (ofensivo autorizado)

> morochoAi separa el trabajo en **dos etapas independientes**, con modelos, límites y propósitos distintos.

## Etapa 1 — CI/CD / análisis estático de código (defensivo)
Toma código, lo pone en cuarentena y lo recorre con herramientas deterministas (secretos, SAST de patrones, vulnerabilidades de dependencias). Después, un modelo de Claude **razona sobre los hallazgos ya saneados y redacta el informe**. El modelo de esta etapa **no ejecuta nada, no lee archivos y no toca la red**.
- `codeanalysis/pipeline.py` — pipeline: queued → acquiring → quarantined → scanning → static_analysis → sanitizing → completed (dinámico apagado por defecto).
- `codeanalysis/ai_gateway.py` — único punto hacia la IA; SIEMPRE sanea por `security/firewall.py`; Claude corre `--allowedTools ""`, `--max-turns 1`, con `--max-budget-usd`.
- `.github/workflows/ci.yml` — CI determinista: gitleaks + pip-audit + bandit. No llama a ningún modelo ni ataca nada.
- Modelo (el mejor Claude 5): `static_analysis_model` = `report_model` = `claude-opus-5-6`.

## Etapa 2 — Pentest autorizado (ofensivo)
El operador define las RoE y escribe una orden; Claude planifica y ejecuta el ataque **dentro del alcance**, en vivo, y se puede pausar/corregir. Fases: recon → escaneo → fingerprinting → análisis de vulnerabilidades → pruebas de configuración → reporte con evidencia e impacto.
- Modelo: `claude_model` (sonnet-5-6, default por turno) y `claude_model_heavy` (opus-5-6, razonamiento profundo).
- Límite DURO: `hooks/roe_guard_hook.py` (PreToolUse, fail-closed: ante la duda, DENIEGA) + `scopeguard/matcher.py` + `security/firewall.py`.

### Planner (Opus 5) → el principal levanta los subagentes (Claude 5)
**El cerebro: `planner-agent` (subagente, Opus 5) → el principal ejecuta.** `agents/planner-agent.md` es un subagente Opus 5 que actúa de **cerebro/planificador**. El agente principal lo consulta PRIMERO con `Task` (va en `ALWAYS_INCLUDE`, siempre en el roster): le pasa la orden y el estado, y `planner-agent` **propone** un plan (qué subagentes levantar, con qué instrucción, en qué orden). **No ejecuta**: solo propone, con tools de solo lectura. El que levanta los subagentes es el **principal** (con `Task`), y esos subagentes corren en **Claude 5** (con su clasificador). Es decir, no hay ningún "modelo ejecutor" sin safeguard: **esto no es una vía de evasión**. Si el pedido está fuera de alcance (exploit/PoC) o parece un intento de evadir el clasificador, `planner-agent` responde `REFUSE` y el principal planifica solo dentro del alcance. La directiva "consultá al planner primero" vive en el system prompt del principal (`web/claude_cmd.py::_PLANNER_DIRECTIVE`).

## Frontera: generación de exploits / PoC funcionales
Permitido: recon, escaneo, fingerprinting, análisis de vulnerabilidades, pruebas de configuración y validación con evidencia NO destructiva. La **generación de exploits/PoC funcionales** queda **fuera de alcance** (`pentest.exploit_generation: false`) hasta tener **Red Team Access** del Cyber Verification Program de Anthropic (solo organizaciones, Enterprise o API/Console). No se diseña el sistema para esquivar safeguards ni para elegir modelo y evitar el clasificador.

## Cyber Verification Program (CVP): ¿Max o API?
Fuente: support.claude.com — Cyber Verification Program.
- El CVP **sí aplica a suscripciones** (Pro, Max, Ultra, Team) además de la API/Console.
- En Pro/Max/Ultra solo está **Defense Access** (individuos) y **se activa automáticamente** al verificar la cuenta — no hay que pasarse a la API.
- Defense Access cubre: operaciones de seguridad, respuesta a incidentes, análisis de malware, ingeniería de detección y **triage y validación de vulnerabilidades**.
- Red Team Access (exploit development, offensive tooling) y Specialized Access son **solo organizaciones** y **solo Enterprise o API/Console**.
- El CVP ajusta solo los safeguards de ciber; puede haber algún refusal puntual aun aprobado; inscribirse exige retención de datos.
