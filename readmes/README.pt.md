<div align="center">

# 🧭 morochoAi

**Pentest assistido por IA, direto do seu navegador.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](../LICENSE) ![runs](https://img.shields.io/badge/runs-localhost-blue.svg) ![mode](https://img.shields.io/badge/mode-single%20user-orange.svg)

**Languages:** [English](../README.md) · [Español](README.es.md) · **Português** · [中文](README.zh.md) · [Français](README.fr.md) · [日本語](README.ja.md)

</div>

---

morochoAi é um framework de red team que orquestra o Claude para descobrir, analisar e verificar vulnerabilidades em sistemas que você está autorizado a testar — com regras de escopo, isolamento e evidências desde o projeto. Você descreve o alvo, e a IA planeja, executa e encadeia os testes enquanto você acompanha ao vivo e pode pausar ou corrigir.

> ⚠️ **Apenas para uso autorizado.** Use o morochoAi somente contra sistemas de sua propriedade ou para os quais você tenha permissão **explícita e por escrito** (sua própria infraestrutura, um programa de bug bounty que o permita, ou um engajamento com contrato). O uso não autorizado é ilegal e é de sua inteira responsabilidade.

## Recursos

- **Um prompt, um pentest.** Descreva o alvo e a IA monta o plano, executa e encadeia os testes — mostrados ao vivo.
- **Regras de Engajamento (RoE).** Você define escopo, exclusões, credenciais de teste e ataques proibidos. A IA permanece dentro desse limite (imposto por um hook de segurança rígido).
- **Achados com evidências.** Cada vulnerabilidade fica atada à prova que a demonstra (requisições, saídas, capturas), com severidade CVSS.
- **Executor isolado.** Os comandos rodam com um usuário sem privilégios e nunca veem suas chaves.
- **Firewall de dados.** Mascara ou tokeniza os dados sensíveis do alvo antes de chegarem à IA.
- **Plano de ataque em paralelo.** Vários workers trabalham sobre um plano de passos persistente; pause, retome e ajuste.
- **Análise de código (SAST) assistida por IA.** Envie código ou um repositório e deixe a IA caçar falhas.
- **IA local opcional.** Ative um modelo local (Ollama) para tarefas de apoio — resumos, leituras — para economizar na sua IA principal. Desativada por padrão.
- **Estatísticas de uso.** Quanto você gasta, suas ferramentas mais usadas e quanto você já consumiu da janela de 5 horas da sua conta Claude.
- **Tudo via web.** Nada de CLI — uma interface limpa no seu navegador.

## Início rápido

Requisitos: Docker (no Windows: Docker Desktop + WSL2) e uma assinatura do Claude (Pro/Max).

```bash
git clone https://github.com/inakiSarobe/morochoAi.git
cd morochoAi
cp config.example.json config.json
bash scripts/docker-up.sh
```

Abra http://localhost:8711 . Roda apenas no seu PC — nada é exposto à rede.

## Conecte sua IA

O morochoAi não vem com nenhuma conta — você usa a sua.

- **Claude (o motor).** No app, vá em **🔌 Claude Account** e siga os passos para conectar sua assinatura do Claude. Você pode conectar mais de uma conta para rodar tarefas em paralelo e ver o uso de cada uma. É isso que impulsiona o pentest.
- **IA local (apoio opcional).** Em **⚙ System → Local AI** você pode ativar um modelo local (Ollama) para tarefas de apoio, como resumir saídas longas. Quando está desligado, essas tarefas usam sua conta Claude. O pentest funciona do mesmo jeito de qualquer forma.

## Como funciona

Interface web (FastAPI) → orquestrador → Claude através de um MCP interno de pentest → executor isolado + firewall de dados → evidências e relatórios. As RoE são o limite rígido: a IA nunca sai do escopo que você define. Um único usuário administrador (você); sem gestão de usuários nem contas de serviço.

## Segurança e privacidade

- Roda somente em localhost: o servidor não é exposto à rede e rejeita requisições vindas de outras páginas do navegador.
- Usuário único (você, admin). Sem cadastro, sem multi-tenant.
- Executor isolado e firewall de dados ligados por padrão.
- Não inclui credenciais nem contas — cada um usa a sua.

## Uso responsável

O morochoAi é uma ferramenta de segurança ofensiva destinada a testes autorizados. Não a use contra terceiros sem permissão. Os autores não se responsabilizam por uso indevido.

## Licença

MIT — veja [LICENSE](../LICENSE).
