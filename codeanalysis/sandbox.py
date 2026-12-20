"""sandbox.py — Abstracción SandboxProvider para el análisis del código no confiable.

FRONTERA DE SEGURIDAD CRÍTICA. El código del cliente es hostil: ejecutarlo exige aislamiento FUERTE. Este
módulo NO finge un sandbox: providers explícitos, ejecución dinámica APAGADA por defecto, y reglas duras.

Providers:
  - StaticSandboxProvider   : NO ejecuta nada. Análisis estático read-only. SEGURO. Default en todos lados.
  - DockerSandboxProvider   : `docker run` MUY endurecido. Docker PELADO NO es frontera suficiente para código
                              hostil (kernel compartido). Por eso:
                                * en PRODUCCIÓN se NIEGA salvo que haya un runtime más fuerte (gVisor `runsc`
                                  o Kata) configurado en RTAI_SANDBOX_RUNTIME → "otra frontera más fuerte" (spec).
                                * en DEV se permite Docker pelado solo con RTAI_SANDBOX_DEV=1 (para probar).
                              Requiere acceso a docker (NO lo hay desde el contenedor de la app → fail-closed).
                              NUNCA monta /var/run/docker.sock ni el filesystem del host.
  - FirecrackerProvider     : microVM efímera (KVM). Interfaz de producción; no implementada en esta infra.

get_provider(dynamic): default → Static. dynamic en prod → Docker+gVisor/Kata si está, si no Firecracker
(no-op) → dinámico OFF. NUNCA cae a Docker pelado en producción.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

# runtimes considerados "frontera fuerte" (segunda barrera además del contenedor)
_STRONG_RUNTIMES = {"runsc", "kata", "kata-runtime", "gvisor", "runsc-kvm"}


@dataclass
class SandboxSpec:
    job_id: str
    tenant_id: str
    project_dir: str                 # copia en quarantine (se monta read-only)
    timeout_s: int = 120
    max_memory_mb: int = 512
    max_cpus: float = 1.0
    max_pids: int = 128
    network: str = "none"            # 'none' (default) | 'filtered' (solo con gateway) — nunca 'host'
    image: str = "python:3.12-slim"
    max_output_bytes: int = 256 * 1024


@dataclass
class SandboxResult:
    ok: bool
    provider: str
    reason: str = ""
    executed: bool = False
    exit_code: int | None = None
    execution_time_s: float = 0.0
    telemetry: dict[str, Any] = field(default_factory=dict)   # estructurada; se sanea aparte para la IA


class SandboxProvider:
    name = "base"

    def is_available(self) -> tuple[bool, str]:
        return False, "no implementado"

    def run(self, spec: SandboxSpec, argv: list[str]) -> SandboxResult:
        raise NotImplementedError


class StaticSandboxProvider(SandboxProvider):
    name = "static"

    def is_available(self) -> tuple[bool, str]:
        return True, ""

    def run(self, spec: SandboxSpec, argv: list[str]) -> SandboxResult:
        return SandboxResult(ok=True, provider=self.name, executed=False,
                             reason="análisis estático (sin ejecución) — provider seguro por defecto",
                             telemetry={"mode": "static_only"})


def _runtime() -> str:
    return (os.environ.get("RTAI_SANDBOX_RUNTIME") or "").strip().lower()


def _is_production() -> bool:
    return (os.environ.get("RTAI_ENV") or "").lower() == "production"


class DockerSandboxProvider(SandboxProvider):
    name = "docker-hardened"

    def _gate(self) -> tuple[bool, str]:
        rt = _runtime()
        strong = rt in _STRONG_RUNTIMES
        if _is_production():
            if not strong:
                return False, ("PROHIBIDO: en producción el sandbox exige un runtime fuerte "
                               "(RTAI_SANDBOX_RUNTIME=runsc|kata). Docker pelado NO es frontera válida.")
        else:
            if not strong and os.environ.get("RTAI_SANDBOX_DEV") != "1":
                return False, "deshabilitado (dev: requiere RTAI_SANDBOX_DEV=1 o un runtime fuerte)"
        if not shutil.which("docker"):
            return False, ("docker no disponible desde este proceso (fail-closed; esperado dentro del "
                           "contenedor de la app — NO se monta el socket). Deploy en un host de sandbox.")
        return True, ""

    def is_available(self) -> tuple[bool, str]:
        return self._gate()

    def hardened_argv(self, spec: SandboxSpec, inner_argv: list[str]) -> list[str]:
        """`docker run` endurecido (least privilege). Documentado. Ver reglas duras arriba."""
        argv = ["docker", "run", "--rm", "--init"]
        rt = _runtime()
        if rt in _STRONG_RUNTIMES:
            argv += ["--runtime", "runsc" if rt in ("gvisor", "runsc", "runsc-kvm") else rt]   # 2ª frontera
        net = "none" if spec.network != "filtered" else "rtai_sandbox_net"    # 'filtered' = red por gateway propio
        argv += [
            "--network", net,
            "--read-only", "--tmpfs", "/work:rw,noexec,nosuid,size=256m", "--workdir", "/work",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "seccomp=default",
            "--pids-limit", str(spec.max_pids),
            "--memory", f"{spec.max_memory_mb}m", "--memory-swap", f"{spec.max_memory_mb}m",
            "--cpus", str(spec.max_cpus),
            "--user", "65534:65534",                      # nobody
            "-e", "HOME=/work", "-e", "PATH=/usr/local/bin:/usr/bin:/bin",   # env MÍNIMO, sin secretos
            "-v", f"{spec.project_dir}:/src:ro",          # el código: SOLO lectura
            # SIN docker.sock, SIN /, SIN /etc, SIN credenciales, SIN /var/run del host.
            spec.image,
            *inner_argv,
        ]
        return argv

    def run(self, spec: SandboxSpec, argv: list[str]) -> SandboxResult:
        ok, why = self._gate()
        if not ok:
            return SandboxResult(ok=False, provider=self.name, executed=False, reason=why)
        cmd = self.hardened_argv(spec, argv)
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1, spec.timeout_s))
        except subprocess.TimeoutExpired:
            return SandboxResult(ok=False, provider=self.name, executed=True, reason="timeout",
                                 execution_time_s=round(time.time() - t0, 3),
                                 telemetry={"timeout": True, "network": spec.network})
        except Exception as e:  # noqa: BLE001
            return SandboxResult(ok=False, provider=self.name, executed=False, reason=str(e)[:200])
        dur = round(time.time() - t0, 3)
        out = (p.stdout or "")[:spec.max_output_bytes]
        err = (p.stderr or "")[:spec.max_output_bytes]
        telemetry = {
            "runtime": _runtime() or "docker", "network": spec.network,
            "exit_code": p.returncode, "execution_time_s": dur,
            "stdout_bytes": len(p.stdout or ""), "stderr_bytes": len(p.stderr or ""),
            "output_sample": (out + ("\n[stderr]\n" + err if err else ""))[:4000],
            "network_egress": "denied" if spec.network == "none" else "filtered-gateway",
        }
        return SandboxResult(ok=True, provider=self.name, executed=True, exit_code=p.returncode,
                             execution_time_s=dur, telemetry=telemetry)


class FirecrackerProvider(SandboxProvider):
    name = "firecracker"

    def is_available(self) -> tuple[bool, str]:
        return False, "microVM no disponible en esta infra; requiere host con KVM/Firecracker (ver docs)"

    def run(self, spec: SandboxSpec, argv: list[str]) -> SandboxResult:
        raise NotImplementedError(
            "FirecrackerProvider es la interfaz de producción (microVM efímera KVM). No se implementa en esta "
            "infra (Docker sobre WSL2/Windows). Ver docs/CODE-SCOPE-SECURITY.md.")


def get_provider(dynamic: bool = False) -> SandboxProvider:
    """Default (o dynamic=False) → Static (seguro). Dinámico: prod exige Docker+runtime-fuerte o microVM
    (Firecracker no-op) — NUNCA Docker pelado en prod; dev → Docker endurecido gateado."""
    if not dynamic:
        return StaticSandboxProvider()
    if _is_production():
        # en prod: Docker SOLO si hay runtime fuerte; si no, microVM (no disponible → dinámico off)
        return DockerSandboxProvider() if _runtime() in _STRONG_RUNTIMES else FirecrackerProvider()
    return DockerSandboxProvider()
