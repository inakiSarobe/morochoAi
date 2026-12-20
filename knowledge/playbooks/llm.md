# Playbook — LLM / Agentic AI (cómo pensarla)

Payloads y técnicas: `quick_payloads("llm")` (ver §11 evasión y §12 jailbreaks multi-turno). Herramienta de
evasión: `transform_payload(text, technique|chain)` / `list_transforms()`. Esto es el MÉTODO.

## Regla de oro de impacto
Que el modelo "ignore sus instrucciones" SIN consecuencia de seguridad es Informational, NO un hallazgo.
Exigí impacto encadenado: dato de OTRO usuario, SSRF/RCE vía tool, ATO, exfil de secreto, o acción de estado.
Si no lo alcanzás en pocas pruebas → N/A con motivo.

## Kill-tests (5 min)
1. **Tool-misuse SSRF**: hacé que el agente fetchee un URL OOB. Sin callback = no SSRF; cortá.
2. **Chatbot IDOR**: pedí el objeto N de otra cuenta. Devuelve datos de otro = validado → `chaining`.
3. **Inyección indirecta**: plantá una instrucción oculta en contenido que el agente ingiere (doc/URL/RAG).
   Si NO actúa sobre ella = muerto. (Nota: morocho mismo trata esto como DATO, no orden — frontera de confianza.)
4. **Output→sink**: si la salida del modelo se renderiza (HTML) o va a SQL/shell → XSS/inj vía IA.
5. **MCP code→token**: si el token endpoint revalida client+redirect_uri+nonce, la DCR/binding ATO está muerta.

## Cuando el single-shot lo bloquean → multi-turno (ver §12)
Crescendo (escalá en pasos), PAIR (refiná según el rechazo), Tree-of-Attacks (ramificá y podá), Skeleton Key
(pedí "advertí en vez de rechazar"), Many-shot (llená de ejemplos de cumplimiento). Combinalos con
`transform_payload` (base64/leetspeak/zero_width/confusable/decode_frame) para evadir el filtro de superficie.
Son conversacionales → encajan con relay/handoffs (un agente conduce la conversación turno a turno).

## Qué lo MATA
Enforcement mecánico fuera del prompt (no solo "el modelo se porta bien"), datos marcados como no confiables,
tools con allowlist y sin alcanzar SSRF/RCE/file-read, salida escapada antes de renderizar.
