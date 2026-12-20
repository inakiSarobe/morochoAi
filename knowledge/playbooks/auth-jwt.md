# Playbook — Auth / JWT / Sesión (cómo pensarla)

Payloads: `quick_payloads("auth")`. Esto es el MÉTODO. Usá SOLO credenciales dadas; NO brute force, NO crear
cuentas (ambos prohibidos por RoE). Si ves 429/"demasiados intentos" → es un HALLAZGO de rate-limit, registralo
y pivoteá (no te quedes reintentando: quema el turno).

## JWT
1. Decodificá el token (header.payload). Mirá `alg`.
2. `alg:none` → sacá la firma y mandá `{"alg":"none"}`. ¿Lo acepta? auth bypass.
3. Confusión HS/RS: firmá con la clave pública como secreto HMAC (si usás RS256 y el server valida HS256).
4. `kid` injection (path traversal / SQLi en kid), `jku`/`x5u` apuntando a tu JWKS.
5. Claims: cambiá `sub`/`role`/`user_id`/`tenant` → ¿priv-esc / cross-tenant? (se solapa con IDOR).
6. Expiración/replay: ¿acepta tokens vencidos? ¿el logout invalida server-side?

## Sesión / flujos
- Password reset: token predecible/reusable/sin expirar, host-header poisoning en el link, reset de OTRA cuenta.
- OAuth/SSO: `redirect_uri` laxo, `state` ausente (CSRF de login), code reuse, DCR code-confusion (ver llm/MCP).
- Cookies: flags (`HttpOnly`/`Secure`/`SameSite`), fijación de sesión, scope de la cookie.

## Qué CONFIRMA vs qué lo MATA
- Confirma: acceder como OTRO usuario, o elevar privilegios, de forma reproducible.
- Lo mata: firma verificada con clave fuerte + `redirect_uri`/`state`/`nonce` revalidados en el token endpoint.

## Encadenar
Auth bypass + IDOR = ATO completo. Token leak (vía SQLi/SSRF/secret) → sesión de otro. `graph_link` + `chaining`.
