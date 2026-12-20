<div align="center">

# 🧭 morochoAi

**AI-assisted penetration testing, from your browser.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE) ![runs](https://img.shields.io/badge/runs-localhost-blue.svg) ![mode](https://img.shields.io/badge/mode-single%20user-orange.svg)

**Languages:** **English** · [Español](readmes/README.es.md) · [Português](readmes/README.pt.md) · [中文](readmes/README.zh.md) · [Français](readmes/README.fr.md) · [日本語](readmes/README.ja.md)

</div>

---

morochoAi is a red-team framework that orchestrates Claude to discover, analyze and verify vulnerabilities on systems you are authorized to test — with scope rules, isolation and evidence baked in from the start. You describe the target, and the AI plans, runs and chains the tests while you watch live and can pause or steer it.

> ⚠️ **Authorized use only.** Use morochoAi only against systems you own or have explicit written permission to test (your own infrastructure, a bug-bounty program that allows it, or a contracted engagement). Unauthorized use is illegal and entirely your responsibility.

## Features

- **One prompt, one pentest.** Describe the target and the AI builds the plan, runs it and chains the tests — shown live.
- **Rules of Engagement (RoE).** You set scope, exclusions, test credentials and forbidden attacks. The AI stays inside that boundary (enforced by a hard security hook).
- **Findings with receipts.** Every vulnerability is tied to the evidence that proves it (requests, outputs, captures), with a CVSS severity.
- **Isolated executor.** Commands run as an unprivileged user and never see your keys.
- **Data firewall.** Masks or tokenizes the target's sensitive data before it reaches the AI.
- **Parallel attack plan.** Several workers run a persistent step plan; pause, resume and adjust.
- **AI-assisted code analysis (SAST).** Upload code or a repo and let the AI hunt for flaws.
- **Optional local AI.** Turn on a local model (Ollama) for support tasks — summaries, readings — to save on your main AI. Off by default.
- **Usage stats.** How much you spend, your most-used tools, and how much of your Claude 5-hour window you've used.
- **All web.** No CLI — a clean interface in your browser.

## Quick start

Requirements: Docker (on Windows: Docker Desktop + WSL2) and a Claude subscription (Pro/Max).

```bash
git clone https://github.com/inakiSarobe/morochoAi.git
cd morochoAi
cp config.example.json config.json
bash scripts/docker-up.sh
```

Open http://localhost:8711 . It runs only on your PC — nothing is exposed to the network.

## Connect your AI

morochoAi ships with no account — you use your own.

- **Claude (the engine).** In the app, go to **🔌 Claude Account** and follow the steps to connect your Claude subscription. You can connect more than one account to run tasks in parallel and see each one's usage. This is what powers the pentest.
- **Local AI (optional support).** In **⚙ System → Local AI** you can turn on a local model (Ollama) for support tasks like summarizing long outputs. When it's off, those tasks use your Claude account. The pentest works the same either way.

## How it works

Web UI (FastAPI) → orchestrator → Claude through an internal pentest MCP → isolated executor + data firewall → evidence and reports. The RoE are the hard limit: the AI never leaves the scope you define. A single administrator user (you); no user management, no service accounts.

## Security and privacy

- Runs on localhost only: the server isn't exposed to the network and rejects requests coming from other browser pages.
- Single user (you, admin). No sign-up, no multi-tenant.
- Isolated executor and data firewall on by default.
- No bundled credentials or accounts — everyone uses their own.

## Responsible use

morochoAi is an offensive-security tool meant for authorized testing. Do not use it against third parties without permission. The authors are not responsible for misuse.

## License

MIT — see [LICENSE](LICENSE).
