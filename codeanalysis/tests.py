"""tests.py — Security test suite del scope `code`. Ejecutar: python -m codeanalysis.tests
Fixtures maliciosos controlados (zip slip, bomba, symlink, SSRF, secretos). Objetivo: probar el AISLAMIENTO."""
from __future__ import annotations

import os
import stat
import tempfile
import zipfile
from pathlib import Path

from codeanalysis import ssrf, archive, validate, secrets_scan, sandbox, storage

_OK = {"n": 0, "fail": 0}


def check(name, cond, extra=""):
    _OK["n"] += 1
    if not cond:
        _OK["fail"] += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra else ""))


def _fake_resolver(mapping):
    return lambda host: mapping.get(host, [])


def test_ssrf():
    print("== SSRF ==")
    R = _fake_resolver({"good.example.com": ["93.184.216.34"], "evil.example.com": ["169.254.169.254"],
                        "rebind.example.com": ["8.8.8.8", "127.0.0.1"]})
    check("bloquea localhost", not ssrf.validate_repo_url("http://localhost/repo", resolver=R).ok)
    check("bloquea 127.0.0.1 literal", not ssrf.validate_repo_url("https://127.0.0.1/x", resolver=R).ok)
    check("bloquea metadata 169.254.169.254", not ssrf.validate_repo_url("http://169.254.169.254/", resolver=R).ok)
    check("bloquea RFC1918 (10.x) literal", not ssrf.validate_repo_url("https://10.0.0.5/x", resolver=R).ok)
    check("bloquea IPv6 loopback", not ssrf.validate_repo_url("http://[::1]/x", resolver=R).ok)
    check("bloquea IPv4-mapped metadata", ssrf.ip_is_blocked("::ffff:169.254.169.254")[0])
    check("bloquea esquema file://", not ssrf.validate_repo_url("file:///etc/passwd", resolver=R).ok)
    check("bloquea puerto raro (6379 redis)", not ssrf.validate_repo_url("http://good.example.com:6379/x", resolver=R).ok)
    check("bloquea credenciales embebidas", not ssrf.validate_repo_url("https://user:pass@good.example.com/x", resolver=R).ok)
    check("bloquea .internal", not ssrf.validate_repo_url("https://svc.internal/x", resolver=R).ok)
    check("host que resuelve a IP privada -> bloqueado", not ssrf.validate_repo_url("https://evil.example.com/x", resolver=R).ok)
    check("rebinding: alguna IP privada -> bloquea todo", not ssrf.validate_repo_url("https://rebind.example.com/x", resolver=R).ok)
    ok = ssrf.validate_repo_url("https://good.example.com/acme/repo.git", resolver=R)
    check("permite repo público válido (IP fijada)", ok.ok and ok.pinned_ips == ["93.184.216.34"], ok.reason)


def _make_zip(path, entries):
    with zipfile.ZipFile(path, "w") as z:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode:
                info.external_attr = mode << 16
            z.writestr(info, data)


def test_archive():
    print("== Archivos comprimidos ==")
    tmp = Path(tempfile.mkdtemp())
    # zip slip
    zp = tmp / "slip.zip"; _make_zip(zp, [("../../evil.txt", b"x", 0)])
    dest = tmp / "out1"
    r = archive.safe_extract(str(zp), str(dest))
    check("Zip Slip rechazado (no escribe afuera)", any("traversal" in x or "evil" in x for x in r.rejected)
          and not (tmp / "evil.txt").exists(), r.rejected)
    # symlink
    zp2 = tmp / "sym.zip"; _make_zip(zp2, [("link", b"/etc/passwd", 0o120777)])
    r2 = archive.safe_extract(str(zp2), str(tmp / "out2"))
    check("symlink en zip rechazado", any("symlink" in x for x in r2.rejected), r2.rejected)
    # bomba (total)
    zp3 = tmp / "bomb.zip"; _make_zip(zp3, [("big.txt", b"A" * 5000, 0)])
    r3 = archive.safe_extract(str(zp3), str(tmp / "out3"),
                              archive.ExtractLimits(max_total_bytes=1000))
    check("bomba de descompresión (total) rechazada", not r3.ok and "bomba" in r3.reason.lower(), r3.reason)
    # demasiados archivos
    zp4 = tmp / "many.zip"; _make_zip(zp4, [(f"f{i}.txt", b"x", 0) for i in range(6)])
    r4 = archive.safe_extract(str(zp4), str(tmp / "out4"), archive.ExtractLimits(max_files=3))
    check("demasiados archivos rechazado", not r4.ok, r4.reason)
    # nested detectado + válido extraído
    zp5 = tmp / "ok.zip"; _make_zip(zp5, [("src/app.py", b"print(1)", 0), ("inner.zip", b"PK\x03\x04", 0)])
    r5 = archive.safe_extract(str(zp5), str(tmp / "out5"))
    check("zip válido extrae y detecta nested", r5.ok and r5.files >= 1 and "inner.zip" in r5.nested_archives, r5)
    check("archivo válido quedó dentro del destino", (tmp / "out5" / "src" / "app.py").exists())


def test_validate():
    print("== Validación de árbol ==")
    tmp = Path(tempfile.mkdtemp())
    root = tmp / "proj"; (root / "a").mkdir(parents=True)
    (root / "a" / "code.py").write_text("print('hola')")
    (root / "a" / "bin").write_bytes(b"\x7fELF\x00\x01binario")
    rep = validate.validate_tree(str(root))
    check("árbol normal OK", rep.ok, rep.reason)
    check("detecta binario", any("bin" in b for b in rep.binaries), rep.binaries)
    # symlink que escapa
    try:
        os.symlink("/etc/passwd", root / "a" / "escape")
        rep2 = validate.validate_tree(str(root))
        check("symlink que escapa -> rechazado", not rep2.ok and rep2.escaping_symlinks, rep2.reason)
    except OSError:
        check("symlink que escapa -> rechazado (symlink no soportado, skip)", True)


def test_secrets():
    print("== Secret scanning (findings redactados) ==")
    tmp = Path(tempfile.mkdtemp())
    (tmp / "config.py").write_text(
        "AWS='AKIAIOSFODNN7EXAMPLE'\npassword = 'SuperSecreta123'\nnormal = 42\n")
    (tmp / ".env").write_text("DB_PASSWORD=hunter2\n")
    res = secrets_scan.scan_tree(str(tmp))
    cats = {f.category for f in res.findings}
    check("detecta AWS key", "AWS_KEY" in cats, cats)
    check("detecta password/secret", "SECRET" in cats or "PASSWORD" in cats, cats)
    check("detecta .env", ".env" in res.env_files, res.env_files)
    blob = " ".join(f.redacted for f in res.findings)
    check("NO filtra el valor real (redactado)", "AKIAIOSFODNN7EXAMPLE" not in blob and "SuperSecreta123" not in blob, blob[:120])


def test_sandbox():
    print("== SandboxProvider (dinámico APAGADO por defecto + reglas duras) ==")
    for k in ("RTAI_SANDBOX_DEV", "RTAI_ENV", "RTAI_SANDBOX_RUNTIME"):
        os.environ.pop(k, None)
    p = sandbox.get_provider(dynamic=False)
    check("default = Static (seguro)", p.name == "static")
    spec = sandbox.SandboxSpec(job_id="j1", tenant_id="u1", project_dir="/tmp")
    check("Static NO ejecuta", p.run(spec, ["python", "app.py"]).executed is False)

    dk = sandbox.DockerSandboxProvider()
    check("Docker se NIEGA sin dev ni runtime (dev)", not dk.is_available()[0], dk.is_available()[1])

    print("== producción: Docker PELADO prohibido; exige runtime fuerte ==")
    os.environ["RTAI_ENV"] = "production"
    check("prod sin runtime fuerte -> get_provider(True)=Firecracker (no Docker)",
          sandbox.get_provider(True).name == "firecracker")
    os.environ["RTAI_SANDBOX_RUNTIME"] = "runsc"
    check("prod + runsc -> get_provider(True)=docker-hardened", sandbox.get_provider(True).name == "docker-hardened")
    # aun con runsc, si no hay docker en el proceso -> fail-closed
    check("sin docker en el proceso -> NO disponible (fail-closed)", not sandbox.DockerSandboxProvider().is_available()[0])

    print("== argv endurecido: red none, cap-drop ALL, read-only, runtime fuerte, sin docker.sock ==")
    argv = " ".join(sandbox.DockerSandboxProvider().hardened_argv(spec, ["sh", "-c", "echo hi"]))
    for needle in ("--network none", "--cap-drop ALL", "--read-only", "--security-opt no-new-privileges",
                   "--runtime runsc", "--user 65534:65534", "/src:ro"):
        check(f"argv incluye {needle}", needle in argv, argv[:80])
    check("argv NO monta docker.sock ni el host", "docker.sock" not in argv and "/etc:" not in argv and " / " not in argv)

    print("== Firecracker no finge sandbox ==")
    check("Firecracker no disponible", not sandbox.FirecrackerProvider().is_available()[0])
    raised = False
    try:
        sandbox.FirecrackerProvider().run(spec, [])
    except NotImplementedError:
        raised = True
    check("Firecracker.run lanza NotImplemented", raised)
    for k in ("RTAI_ENV", "RTAI_SANDBOX_RUNTIME"):
        os.environ.pop(k, None)


def test_storage():
    print("== Storage path-safe + tenant isolation ==")
    check("safe_id neutraliza traversal", storage.safe_id("../../etc/passwd") == "etc-passwd", storage.safe_id("../../etc/passwd"))
    check("safe_id nunca vacío", storage.safe_id("") == "x")
    jr = storage.job_root("u5", storage.new_project_id(), storage.new_job_id())
    check("job_root bajo data/code", str(jr).replace("\\", "/").find("/data/code/u5/") > 0, str(jr))
    check("within_tenant bloquea cross-tenant",
          not storage.within_tenant(str(storage.BASE / "u9" / "x"), "u5"))
    check("within_tenant permite el propio", storage.within_tenant(str(storage.job_root("u5", "p", "j")), "u5"))


def run():
    for t in (test_ssrf, test_archive, test_validate, test_secrets, test_sandbox, test_storage):
        try:
            t()
        except Exception as e:  # noqa: BLE001
            check(f"{t.__name__} corrió sin excepción", False, repr(e))
    print(f"\n==== {_OK['n']-_OK['fail']}/{_OK['n']} PASS ====",
          "TODO OK" if _OK["fail"] == 0 else f"{_OK['fail']} FALLOS")
    return _OK["fail"] == 0


if __name__ == "__main__":
    import sys
    sys.exit(0 if run() else 1)
