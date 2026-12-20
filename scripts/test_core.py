import sys, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from memory import store, vmemory
from tools_forge import forge
from orchestrator import router, ollama_client, context_builder

print("== store ==")
fid = store.add_finding("acme-demo", "high", "IDOR", "IDOR en /api/v2/orders",
                        "app.acme.com", "GET /api/v2/orders/1002 con user1 devuelve pedido de user2",
                        "Validar ownership: order.user_id == session.user_id antes de responder.")
vmemory.add(f"finding:{fid}", "finding", "IDOR en /api/v2/orders order_id secuencial",
            {"severity": "high", "title": "IDOR en /api/v2/orders"})
print("finding id:", fid, "| stats:", store.stats())

print("\n== vmemory recall ==")
print(json.dumps(vmemory.search("acceso a pedidos de otro usuario por id", k=3), ensure_ascii=False))
print("vmemory info:", vmemory.info())

print("\n== forge ==")
code = "import sys\nprint('probe', sys.argv[1:])\n"
print(forge.save_tool("orders_idor_probe", "python",
                      "Prueba IDOR incrementando order_id", code, tags="idor api"))
print(forge.run_tool("orders_idor_probe", ["1001", "1002"]))
print("find:", json.dumps(forge.find_tools("idor en pedidos", k=3), ensure_ascii=False))

print("\n== router ==")
plan = router.plan_turn("encadena el IDOR con un SSRF en el webhook para escalar",
                        "sonnet", "opus", k=4)
print(json.dumps(plan, ensure_ascii=False, indent=2))

print("\n== context_builder ==")
store.add_turn("acme-demo", "user", "revisá /api/v2/orders por IDOR")
print(context_builder.build_context("acme-demo", "IDOR en pedidos")[:600])

print("\n== ollama health ==")
print(ollama_client.health())
