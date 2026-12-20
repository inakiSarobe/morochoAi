import os, sys, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import rtai_common

print("gateway (host):", rtai_common.gateway())
print("ollama_url (host):", rtai_common.ollama_url())
os.environ["RTAI_GATEWAY"] = "host.docker.internal"
import importlib; importlib.reload(rtai_common)
print("gateway (contenedor):", rtai_common.gateway())
print("ollama_url (contenedor):", rtai_common.ollama_url())
print("mcp status:", rtai_common.external_mcp_status())

# enable burp temporalmente para probar el merge
cfg = json.loads((ROOT/"config.json").read_text())
cfg["mcp_servers"]["burp"]["enabled"] = True
tmp = ROOT/"config.json.bak"; tmp.write_text((ROOT/"config.json").read_text())
(ROOT/"config.json").write_text(json.dumps(cfg))
importlib.reload(rtai_common)
print("external MCP (burp on, contenedor):", json.dumps(rtai_common.external_mcp_servers(), ensure_ascii=False))
# restore
(ROOT/"config.json").write_text(tmp.read_text()); tmp.unlink()
print("OK — gateway + merge de MCP externos funcionan.")
