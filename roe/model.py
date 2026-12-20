"""model.py — Estructura y validacion de las Reglas de Compromiso (RoE)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "rules" / "roe_categories.json"


def categories_catalog() -> list[dict[str, Any]]:
    """Catalogo de categorias prohibibles (para la UI y el guard)."""
    try:
        return json.loads(CATALOG.read_text(encoding="utf-8")).get("categories", [])
    except Exception:
        return []


@dataclass
class ScopeItem:
    kind: str            # domain | api | ip | cidr | url
    value: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value}


@dataclass
class Credential:
    label: str = ""
    username: str = ""
    password: str = ""
    notes: str = ""      # ej: "rol admin", "cuenta de prueba B"

    def to_dict(self) -> dict:
        return {"label": self.label, "username": self.username,
                "password": self.password, "notes": self.notes}


@dataclass
class AuditRec:
    """Recomendacion de auditoria dada por el pentester (pista dirigida)."""
    asset: str = ""      # ej: "/api/v2/orders" o "api.acme.com"
    kind: str = ""       # ej: "IDOR", "SQLi", "SSRF"
    note: str = ""       # ej: "probar order_id secuencial con user1 vs user2"

    def to_dict(self) -> dict:
        return {"asset": self.asset, "kind": self.kind, "note": self.note}


@dataclass
class Stability:
    max_rps: int = 10           # techo de requests/seg agregadas
    max_concurrency: int = 5    # conexiones concurrentes maximas
    no_stress: bool = True      # nada de load/stress/flood
    no_prod_writes: bool = True # nada de POST/PUT/DELETE que muten estado real
    quiet_hours: str = ""       # ventana permitida, texto libre ("02:00-06:00 ART")

    def to_dict(self) -> dict:
        return {"max_rps": self.max_rps, "max_concurrency": self.max_concurrency,
                "no_stress": self.no_stress, "no_prod_writes": self.no_prod_writes,
                "quiet_hours": self.quiet_hours}


@dataclass
class RoE:
    engagement: str = "default"
    client: str = ""
    authorized_by: str = ""
    scope_in: list[ScopeItem] = field(default_factory=list)
    scope_out: list[str] = field(default_factory=list)     # hosts/patrones excluidos
    credentials: list[Credential] = field(default_factory=list)
    forbidden: list[str] = field(default_factory=list)     # ids de categorias prohibidas
    stability: Stability = field(default_factory=Stability)
    extra_rules: str = ""
    audit_recs: list[AuditRec] = field(default_factory=list)

    # ---- serializacion ----
    def to_dict(self) -> dict:
        return {
            "engagement": self.engagement,
            "client": self.client,
            "authorized_by": self.authorized_by,
            "scope_in": [s.to_dict() for s in self.scope_in],
            "scope_out": list(self.scope_out),
            "credentials": [c.to_dict() for c in self.credentials],
            "forbidden": list(self.forbidden),
            "stability": self.stability.to_dict(),
            "extra_rules": self.extra_rules,
            "audit_recs": [a.to_dict() for a in self.audit_recs],
        }

    def public_dict(self) -> dict:
        """Como to_dict pero enmascarando las contraseñas (para responder al frontend)."""
        d = self.to_dict()
        for c in d["credentials"]:
            if c.get("password"):
                c["password"] = "********"
        return d

    # ---- helpers de negocio ----
    def scope_entries(self) -> list[dict]:
        """Formato que consume el scope-guard (scopeguard.matcher)."""
        return [{"kind": s.kind, "value": s.value, "is_authorized": True} for s in self.scope_in]

    def forbidden_labels(self) -> list[str]:
        cat = {c["id"]: c["label"] for c in categories_catalog()}
        return [cat.get(f, f) for f in self.forbidden]

    def is_valid(self) -> tuple[bool, str]:
        if not self.scope_in:
            return False, "El scope autorizado esta vacio: agrega al menos un dominio/IP/API."
        for s in self.scope_in:
            if not s.value.strip():
                return False, "Hay un item de scope sin valor."
        return True, ""


def roe_from_dict(d: dict[str, Any]) -> RoE:
    st = d.get("stability", {}) or {}
    return RoE(
        engagement=(d.get("engagement") or "default").strip() or "default",
        client=d.get("client", ""),
        authorized_by=d.get("authorized_by", ""),
        scope_in=[ScopeItem(kind=(x.get("kind") or "domain"), value=(x.get("value") or "").strip())
                  for x in (d.get("scope_in") or []) if (x.get("value") or "").strip()],
        scope_out=[str(x).strip() for x in (d.get("scope_out") or []) if str(x).strip()],
        credentials=[Credential(label=c.get("label", ""), username=c.get("username", ""),
                                password=c.get("password", ""), notes=c.get("notes", ""))
                     for c in (d.get("credentials") or [])],
        forbidden=[str(x) for x in (d.get("forbidden") or [])],
        stability=Stability(
            max_rps=int(st.get("max_rps", 10) or 10),
            max_concurrency=int(st.get("max_concurrency", 5) or 5),
            no_stress=bool(st.get("no_stress", True)),
            no_prod_writes=bool(st.get("no_prod_writes", True)),
            quiet_hours=st.get("quiet_hours", ""),
        ),
        extra_rules=d.get("extra_rules", ""),
        audit_recs=[AuditRec(asset=a.get("asset", ""), kind=a.get("kind", ""), note=a.get("note", ""))
                    for a in (d.get("audit_recs") or [])],
    )


def default_roe() -> RoE:
    """RoE inicial con las categorias peligrosas ya prohibidas por defecto."""
    forb = [c["id"] for c in categories_catalog() if c.get("default_forbidden")]
    return RoE(forbidden=forb)


def load_roe(path: Path) -> RoE:
    if not path.exists():
        return default_roe()
    try:
        return roe_from_dict(json.loads(path.read_text(encoding="utf-8")))
    except Exception:
        return default_roe()
