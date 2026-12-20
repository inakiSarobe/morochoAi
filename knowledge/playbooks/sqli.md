# Playbook — SQL Injection (cómo pensarla)

Payloads listos: `quick_payloads("sqli")`. Esto es el MÉTODO.

## Kill-test (5 min)
1. **Señal diferencial**: un param (id/search/order/filter) responde distinto ante `'`, `"`, `)`,
   comilla+comentario. error-based → boolean (`' AND 1=1-- -` vs `' AND 1=2-- -`) → time (`' AND SLEEP(3)-- -`).
   Un diferencial REPRODUCIBLE = confirmado. Un solo payload fallido NO mata la clase.
2. **Login bypass** si hay form de auth: `admin'-- -`, `' OR 1=1 LIMIT 1-- -`.
3. Confirmado → enumerá y extraé SOLO lo necesario para demostrar impacto (no dumpees PII masiva; eso es
   `data_exfil`, prohibido). `sqlmap -u "URL" -p PARAM --batch` para acelerar, respetando estabilidad (rate).

## Variar la técnica si un intento falla
Contexto numérico vs string; comentarios (`-- -`, `#`, `/**/`); encoding (URL-encode la comilla, doble);
WAF bypass (`/*!50000UNION*/`, case-mixing, `%09`); second-order (se guarda y dispara en otra query);
stacked queries si el driver lo permite.

## Qué CONFIRMA vs qué lo MATA
- Confirma: diferencial reproducible, extracción de un dato de control (versión DB, `current_user`).
- Lo mata: el "error" es genérico y no cambia con el payload; input parametrizado real; WAF que bloquea todo
  por igual sin oráculo.

## Impacto / severidad
La fija el sistema (`record_finding`). Lo que sube el nivel: auth bypass, lectura de datos de OTRA entidad,
RCE vía `xp_cmdshell`/`INTO OUTFILE`. Describí en `reproduce`/`evidence` QUÉ lograste, no "es vulnerable".

## Encadenar (no reportar suelto)
SQLi que saca hashes → `auth`/crackeo; SQLi que lee config → secretos → `chaining`. Registrá relaciones con
`graph_link` y mirá `graph_paths(target="role:admin")` antes de reportar.
