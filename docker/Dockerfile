# RedTeamAI — un solo contenedor: web + bridge + claude CLI + MCP interno + tools de pentest.
# Ollama (GPU) y Burp (GUI) quedan en el host; el contenedor los alcanza por host.docker.internal.
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PATH="/root/go/bin:/usr/local/go/bin:${PATH}" \
    PYTHONPATH=/app \
    RTAI_GATEWAY=host.docker.internal

# --- sistema + herramientas base de pentest (apt) ---
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl wget git jq ca-certificates unzip openssl \
      nmap sqlmap whatweb dnsutils netcat-openbsd iputils-ping \
      build-essential \
    && rm -rf /var/lib/apt/lists/*

# --- Node 20 + claude CLI (motor) ---
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @anthropic-ai/claude-code \
    && rm -rf /var/lib/apt/lists/*

# --- Navegador Chromium para el MCP de Chrome (Playwright) ---
RUN npm install -g @playwright/mcp@latest \
    && npx playwright install --with-deps chromium \
    && rm -rf /root/.npm /var/lib/apt/lists/*

# --- Go + herramientas de recon/scan (prebuilt via go install, siempre compatibles) ---
RUN curl -fsSL https://go.dev/dl/go1.23.4.linux-amd64.tar.gz -o /tmp/go.tgz \
    && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/ffuf/ffuf/v2@latest \
    && go install github.com/hahwul/dalfox/v2@latest \
    && go install github.com/lc/gau/v2/cmd/gau@latest \
    && cp -a /root/go/bin/. /usr/local/bin/ \
    && rm -rf /root/.cache/go-build /root/go/pkg

# --- deps de Python ---
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# --- bake del modelo de embeddings (para no depender de red en runtime) ---
RUN python -c "from fastembed import TextEmbedding; TextEmbedding('BAAI/bge-small-en-v1.5'); print('embed model cached')"

# --- proyecto ---
COPY . /app
WORKDIR /app

# indice RAG de agentes (determinista, se hornea)
RUN python orchestrator/agent_router.py index || true

# --- Fase 1: usuario sin privilegios para ejecutar los comandos del agente ---
# El server corre como root (bind de puertos, chown de los workspaces por engagement). Los comandos
# del agente (tool `sh`, arsenal) BAJAN a este usuario sin privilegios (ver security/exec_sandbox.py).
# Los binarios de go se copiaron a /usr/local/bin para que 'runner' (sin acceso a /root) los alcance.
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin runner \
    && mkdir -p /app/data/workspaces \
    && chmod 0755 /app /app/data /app/data/workspaces
ENV RTAI_RUNNER_UID=1000 \
    RTAI_RUNNER_GID=1000

EXPOSE 8710
ENTRYPOINT ["bash", "/app/docker/entrypoint.sh"]
