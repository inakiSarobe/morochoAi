<div align="center">

# 🧭 morochoAi

**Pentesting asistido por IA, desde tu navegador.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](../LICENSE) ![runs](https://img.shields.io/badge/runs-localhost-blue.svg) ![mode](https://img.shields.io/badge/mode-single%20user-orange.svg)

**Languages:** [English](../README.md) · **Español** · [Português](README.pt.md) · [中文](README.zh.md) · [Français](README.fr.md) · [日本語](README.ja.md)

</div>

---

morochoAi es un framework de red team que orquesta a Claude para descubrir, analizar y verificar vulnerabilidades sobre sistemas que estás autorizado a probar — con reglas de alcance, aislamiento y evidencia desde el diseño. Describís el objetivo y la IA planifica, ejecuta y encadena las pruebas mientras vos lo mirás en vivo y, si querés, lo pausás o lo corregís.

> ⚠️ **Solo para uso autorizado.** Usá morochoAi únicamente contra sistemas de tu propiedad o para los que tengas permiso **explícito y por escrito** (tu infraestructura, un programa de bug bounty que lo permita, o un engagement con contrato). El uso no autorizado es ilegal y es tu entera responsabilidad.

## Características

- **Un prompt, un pentest.** Describís el objetivo y la IA arma el plan, lo ejecuta y encadena las pruebas — mostrándolo en vivo.
- **Reglas de Compromiso (RoE).** Definís alcance, exclusiones, credenciales de prueba y ataques prohibidos. La IA se mantiene dentro de ese límite (impuesto por un hook de seguridad mecánico).
- **Hallazgos con evidencia.** Cada vulnerabilidad queda atada a la prueba que la demuestra (requests, salidas, capturas), con severidad CVSS.
- **Ejecutor aislado.** Los comandos corren con un usuario sin privilegios y nunca ven tus claves.
- **Firewall de datos.** Tapa o tokeniza los datos sensibles del objetivo antes de que lleguen a la IA.
- **Plan de ataque en paralelo.** Varios workers trabajan sobre un plan de pasos persistente; pausá, reanudá y ajustá.
- **Análisis de código (SAST) asistido por IA.** Subís código o un repo y dejás que la IA busque fallas.
- **IA local opcional.** Activás un modelo local (Ollama) para tareas de apoyo — resúmenes, lecturas — y ahorrás en tu IA principal. Desactivada por defecto.
- **Estadísticas de uso.** Cuánto gastás, qué herramientas usás más y cuánto llevás de la ventana de 5 horas de tu cuenta de Claude.
- **Todo por web.** Nada de CLI — una interfaz limpia en tu navegador.

## Inicio rápido

Requisitos: Docker (en Windows: Docker Desktop + WSL2) y una suscripción a Claude (Pro/Max).

```bash
git clone https://github.com/inakiSarobe/morochoAi.git
cd morochoAi
cp config.example.json config.json
bash scripts/docker-up.sh
```

Abrí http://localhost:8711 . Corre solo en tu PC — nada se expone a la red.

## Conectá tu IA

morochoAi no trae ninguna cuenta — usás la tuya.

- **Claude (el motor).** En la app, entrá a **🔌 Claude Account** y seguí los pasos para conectar tu suscripción de Claude. Podés conectar más de una cuenta para correr tareas en paralelo y ver el uso de cada una. Esto es lo que impulsa el pentest.
- **IA local (apoyo opcional).** En **⚙ System → Local AI** podés activar un modelo local (Ollama) para tareas de apoyo, como resumir salidas largas. Cuando está apagado, esas tareas usan tu cuenta de Claude. El pentest funciona igual de cualquier manera.

## Cómo funciona

Interfaz web (FastAPI) → orquestador → Claude a través de un MCP interno de pentest → ejecutor aislado + firewall de datos → evidencia y reportes. Las RoE son el límite duro: la IA nunca sale del alcance que vos definís. Un único usuario administrador (vos); sin gestión de usuarios ni cuentas de servicio.

## Seguridad y privacidad

- Corre solo en localhost: el servidor no se expone a la red y rechaza pedidos originados en otras páginas del navegador.
- Un solo usuario (vos, admin). Sin registro ni multi-tenant.
- Ejecutor aislado y firewall de datos activados por defecto.
- No incluye credenciales ni cuentas — cada quien usa la suya.

## Uso responsable

morochoAi es una herramienta de seguridad ofensiva pensada para pruebas autorizadas. No la uses contra terceros sin permiso. Los autores no se responsabilizan por el mal uso.

## Licencia

MIT — ver [LICENSE](../LICENSE).
