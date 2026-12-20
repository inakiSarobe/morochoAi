# Playbook — IDOR / BOLA (cómo pensarla)

Payloads/ideas: `quick_payloads("idor")`. Esto es el MÉTODO.

## Precondición
Necesitás DOS contextos de identidad (dos cuentas de prueba, o una cuenta + un objeto que no es tuyo). Usá
SOLO las credenciales dadas en la RoE; NO crees cuentas ni hagas fuerza bruta.

## Kill-test (5 min)
1. Identificá referencias a objetos en rutas/params/body/headers: `id`, `user_id`, `order_id`, `uuid`,
   `file`, `account`. Cookie jar para reusar sesión: `curl -c /tmp/j -b /tmp/j`.
2. Con la sesión de userA, pedí el objeto de userB (incrementá/decrementá el id, probá su uuid).
   - Devuelve datos de B = **IDOR confirmado** (acceso cruzado real).
   - Devuelve 403/404/solo lo tuyo = no hay bug (no lo fuerces).
3. Probá también: cambio de método (GET→POST), parámetro duplicado, wrappers (`id[]=`), objeto en header
   (`X-User-Id`), y mass-assignment (mandar campos de más: `role`, `is_admin`, `owner_id`).

## Qué CONFIRMA vs qué lo MATA
- Confirma: acceso a datos/acciones de OTRA entidad a la que no deberías. El impacto es el **acceso cruzado**,
  no repetir datos que el sitio ya muestra públicamente (ver regla público-vs-oculto del core).
- Lo mata: el server valida ownership/tenant en cada acceso; los ids son no-enumerables y no reusables.

## Encadenar
IDOR sobre un token de reset → ATO; IDOR sobre un endpoint de admin → priv-esc. `graph_link('finding:idor',
'exposes','token:reset', ...)` y `graph_paths(target="role:admin")`. Pasá a `chain-builder` si pivotea.
