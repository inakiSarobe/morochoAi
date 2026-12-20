"""codeanalysis — Subsistema del scope `code`: adquisición aislada, quarantine, validación, scanning de
secretos, análisis estático y sandbox dinámico (detrás de un SandboxProvider, apagado por defecto).

FUNDACIÓN DE SEGURIDAD (implementada + testeada en esta infra, sin ejecutar código no confiable):
  - ssrf.py       : guard anti-SSRF para adquirir repos por URL.
  - archive.py    : extracción SEGURA de archivos (Zip Slip / bombas / nested / traversal / symlinks).
  - validate.py   : validación de árbol (tamaño/cantidad/profundidad/symlink/especiales/magic bytes).
  - secrets_scan.py: detección + redacción de secretos (reusa security.firewall) → findings sin valores reales.
  - sandbox.py    : abstracción SandboxProvider (Static seguro por defecto; Dev Docker DEV-ONLY gateado;
                    Firecracker = interfaz para producción). Ejecución dinámica APAGADA por defecto.
  - pipeline.py   : orquestador; capacidades FIJAS (sin planes) + límites técnicos (config.json → code).
  - storage.py    : layout de quarantine/projects/artifacts por tenant, path-safe.

Regla rectora: el código del cliente es 100% NO CONFIABLE. Ver docs/CODE-SCOPE-SECURITY.md.
"""
