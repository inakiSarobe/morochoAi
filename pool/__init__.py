"""pool — Worker Pool + Task Resilience (Session Handoff + Context Management) para RedTeamAI.

Provider-agnóstico: el núcleo le habla a `pool.adapter.ProviderAdapter`. Ver `pool/README.md` para la
arquitectura, el modelo de seguridad, y — importante — la sección "Lo que NO se implementa y por qué"
(rotación de cuentas por límite de uso = evasión, no incluida)."""
