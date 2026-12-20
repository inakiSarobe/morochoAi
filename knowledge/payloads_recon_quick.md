# Quick Recon + Quick Attack — Referencia para Ataque Rápido

## Quick Recon (5 minutos máximo)

### Todo en un solo turno (paralelo):
```bash
# 1. Tech stack + headers de seguridad
whatweb TARGET -v 2>&1 | head -30

# 2. Paths comunes (robots.txt, sitemap, swagger, admin)
curl -s TARGET/robots.txt
curl -s TARGET/sitemap.xml | head -50
curl -s -o /dev/null -w '%{http_code}' TARGET/swagger.json
curl -s -o /dev/null -w '%{http_code}' TARGET/api-docs
curl -s -o /dev/null -w '%{http_code}' TARGET/openapi.json
curl -s -o /dev/null -w '%{http_code}' TARGET/.env
curl -s -o /dev/null -w '%{http_code}' TARGET/admin
curl -s -o /dev/null -w '%{http_code}' TARGET/wp-login.php
curl -s -o /dev/null -w '%{http_code}' TARGET/.git/HEAD

# 3. Headers de la respuesta (security headers, server info)
curl -sI TARGET | grep -iE "server:|x-powered|x-frame|content-security|strict-transport|x-content-type|access-control|set-cookie"

# 4. Links y forms del HTML
curl -s TARGET | grep -oP '(href|action|src)="[^"]*"' | sort -u | head -30

# 5. JavaScript files (buscar secrets, endpoints, API keys)
curl -s TARGET | grep -oP 'src="[^"]*\.js[^"]*"' | sort -u
```

### Con nuclei (scan rápido de vulns conocidas)
```bash
# Scan rápido: solo critical/high, solo los templates más rápidos
nuclei -u TARGET -severity critical,high -type http -timeout 10 -c 25 -silent -o /tmp/nuclei_quick.txt
cat /tmp/nuclei_quick.txt
```

### Con httpx (descubrimiento de servicios)
```bash
# Si tenés un rango/lista de subdominios
echo "TARGET" | httpx -status-code -content-length -title -tech-detect -silent
```

### ffuf (fuzzing de directorios)
```bash
# Wordlist liviana para descubrimiento rápido
ffuf -u TARGET/FUZZ -w /usr/share/wordlists/dirb/common.txt \
  -mc 200,301,302,403 -t 50 -timeout 10 -o /tmp/ffuf_dirs.json -of json -s
```

---

## Quick Attack Checklist (primera pasada)

Probá ESTOS en orden de probabilidad de éxito. Si uno da positivo, profundizá con el agente especialista.

### 1. Archivos expuestos (30 segundos)
```bash
for path in .env .git/HEAD .git/config wp-config.php web.config .DS_Store \
  backup.sql dump.sql database.sql .htaccess server-status debug phpinfo.php \
  elmah.axd trace.axd actuator/env actuator/health api/swagger.json; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "TARGET/$path")
  [ "$code" != "404" ] && echo "$code TARGET/$path"
done
```

### 2. Headers de seguridad faltantes (10 segundos)
```bash
curl -sI TARGET | grep -qiE "strict-transport-security" || echo "FALTA: HSTS"
curl -sI TARGET | grep -qiE "x-content-type-options" || echo "FALTA: X-Content-Type-Options"
curl -sI TARGET | grep -qiE "x-frame-options|content-security-policy.*frame" || echo "FALTA: X-Frame-Options"
curl -sI TARGET | grep -qiE "content-security-policy" || echo "FALTA: CSP"
```

### 3. CORS permisivo (15 segundos)
```bash
curl -sI TARGET -H "Origin: https://evil.com" | grep -i "access-control"
# Si Access-Control-Allow-Origin: https://evil.com → CORS misconfiguration
curl -sI TARGET -H "Origin: null" | grep -i "access-control"
# Si Access-Control-Allow-Origin: null → CORS misconfiguration
```

### 4. Login endpoint (si existe) — probar inyección rápida
```bash
# Identificar el login
curl -s TARGET/login 2>/dev/null | grep -oP 'action="[^"]*"'
# SQLi rápido
curl -s TARGET/login -d "user=admin'-- -&pass=x" -D- | head -10
# Default creds
curl -s TARGET/login -d "user=admin&pass=admin" -D- | head -10
```

### 5. API endpoints (si se encontraron)
```bash
# Probar acceso sin auth
curl -s TARGET/api/users -H "Accept: application/json"
curl -s TARGET/api/v1/users -H "Accept: application/json"
# IDOR: si hay un endpoint con ID
curl -s TARGET/api/users/1 -H "Accept: application/json"
curl -s TARGET/api/users/2 -H "Accept: application/json"
```

### 6. JavaScript analysis (secrets/endpoints)
```bash
# Buscar API keys, tokens, passwords en JS
for js in $(curl -s TARGET | grep -oP 'src="([^"]*\.js)"' | grep -oP '"[^"]*"' | tr -d '"'); do
  full_url="$js"
  echo "$full_url" | grep -q "^http" || full_url="TARGET/$js"
  curl -s "$full_url" | grep -inE "(api[_-]?key|secret|password|token|bearer|authorization|aws_|private_key)" | head -5
done
```

---

## Decisión Rápida: ¿Qué profundizar?

| Si encontraste... | Delegá a... | Prioridad |
|---|---|---|
| Login form | sqli-agent, auth-agent | high |
| API endpoints con IDs | idor-agent | high |
| JavaScript con secrets | secrets-agent | critical |
| Swagger/OpenAPI spec | api-agent (+ openapi_endpoints) | high |
| Versión vieja de software | exploit_lookup → cve_lookup | high |
| .git expuesto | secrets-agent | critical |
| Input reflejado sin sanitizar | xss-agent | medium |
| URL parameter (redirect/fetch) | ssrf-agent | high |
| File upload | upload-agent | high |
| GraphQL endpoint | graphql-agent | high |
