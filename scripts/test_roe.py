import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from roe import store
from roe.guard import check
from roe.prompt import render_roe_block

d = {
    "engagement": "acme-demo", "client": "ACME Corp", "authorized_by": "CISO ACME",
    "scope_in": [{"kind": "domain", "value": "app.acme.com"}, {"kind": "cidr", "value": "10.0.0.0/24"}],
    "scope_out": ["*.partner.com", "billing.acme.com"],
    "credentials": [{"label": "user1", "username": "pentest1", "password": "S3cr3t!", "notes": "rol user"}],
    "forbidden": ["ddos", "supply_chain", "destructive", "social_engineering", "brute_force"],
    "stability": {"max_rps": 8, "max_concurrency": 4, "no_stress": True, "no_prod_writes": True, "quiet_hours": "02:00-06:00 ART"},
    "extra_rules": "No tocar /admin/billing.\nSolo lectura en /api/exports.",
    "audit_recs": [{"asset": "/api/v2/orders", "kind": "IDOR", "note": "order_id secuencial user1 vs user2"}],
}
roe = store.save_dict(d)
ok, msg = roe.is_valid()
print("VALID:", ok, msg)

tests = [
    dict(target="app.acme.com", tool="httpx", method="GET"),
    dict(target="billing.acme.com", tool="httpx", method="GET"),          # excluido
    dict(target="evil.com", tool="httpx", method="GET"),                  # fuera de scope
    dict(target="app.acme.com", method="DELETE"),                         # prod write
    dict(target="app.acme.com", command="hydra -l admin -P rockyou.txt"), # brute force
    dict(target="10.0.0.5", command="ffuf -c 200 -w list"),               # concurrencia > max
    dict(target="10.0.0.9", tool="nuclei", method="GET"),                 # ok
]
for t in tests:
    dec = check(roe, **t)
    print(f"{'ALLOW' if dec.allow else 'DENY ':5} [{dec.category or '-'}] {t}  -> {dec.reason[:70]}")

print("\n--- SYSTEM PROMPT BLOCK (recorte) ---")
print(render_roe_block(roe)[:900])
print("\nengagements:", store.list_engagements())
