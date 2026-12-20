# Playbook — SSRF (cómo pensarla)

Payloads: `quick_payloads("ssrf")`. Esto es el MÉTODO.

## Dónde vive
Cualquier función donde un input remoto influye en una petición saliente del server: `url=`, webhooks,
import-from-URL, generadores de PDF/imagen/screenshot, parsers de XML (XXE→SSRF), proxies, previews de link,
avatar-from-url, SSO metadata, health-checks configurables.

## Kill-test (5 min) — usá un canal OOB
1. Apuntá el parámetro a un URL que controlás (interactsh/colaborador). **Callback recibido = SSRF confirmado.**
   Sin callback en pocos intentos = probablemente no; no insistas.
2. Si hay callback, escalá a interno: `http://169.254.169.254/latest/meta-data/` (AWS),
   `http://metadata.google.internal/` (GCP), `http://127.0.0.1:<puerto>/`, servicios internos del recon.
3. Bypass si filtran: IP decimal/octal/hex, `0.0.0.0`, `[::]`, DNS rebinding, redirect 302 a interno,
   `file://`, `gopher://`, `dict://`.

## Qué CONFIRMA vs qué lo MATA
- Confirma: callback OOB, o respuesta que prueba acceso a un recurso interno/metadata.
- Lo mata: allowlist estricta de dominios + resolución server-side sin seguir redirects + sin esquemas raros.

## Impacto / encadenar
SSRF → metadata cloud → credenciales IAM → pivot (alto impacto). SSRF → puertos internos → otra vuln.
Registrá con `graph_link` y pasá a `cloud-agent`/`chain-builder`. NO reportes "fetchea URLs" sin impacto.
