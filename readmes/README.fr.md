<div align="center">

# 🧭 morochoAi

**Tests d'intrusion assistés par IA, depuis votre navigateur.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](../LICENSE) ![runs](https://img.shields.io/badge/runs-localhost-blue.svg) ![mode](https://img.shields.io/badge/mode-single%20user-orange.svg)

**Languages:** [English](../README.md) · [Español](README.es.md) · [Português](README.pt.md) · [中文](README.zh.md) · **Français** · [日本語](README.ja.md)

</div>

---

morochoAi est un framework de red team qui orchestre Claude pour découvrir, analyser et vérifier des vulnérabilités sur des systèmes que vous êtes autorisé à tester — avec des règles de périmètre, l'isolation et des preuves intégrées dès la conception. Vous décrivez la cible, et l'IA planifie, exécute et enchaîne les tests pendant que vous observez en direct et pouvez l'interrompre ou la guider.

> ⚠️ **Usage autorisé uniquement.** N'utilisez morochoAi que contre des systèmes qui vous appartiennent ou pour lesquels vous disposez d'une autorisation **explicite et écrite** (votre propre infrastructure, un programme de bug bounty qui l'autorise, ou une mission sous contrat). Toute utilisation non autorisée est illégale et relève entièrement de votre responsabilité.

## Fonctionnalités

- **Un prompt, un pentest.** Décrivez la cible et l'IA construit le plan, l'exécute et enchaîne les tests — affichés en direct.
- **Règles d'engagement (RoE).** Vous définissez le périmètre, les exclusions, les identifiants de test et les attaques interdites. L'IA reste à l'intérieur de cette limite (imposée par un hook de sécurité strict).
- **Résultats avec preuves.** Chaque vulnérabilité est liée à la preuve qui la démontre (requêtes, sorties, captures), avec une sévérité CVSS.
- **Exécuteur isolé.** Les commandes s'exécutent avec un utilisateur sans privilèges et ne voient jamais vos clés.
- **Pare-feu de données.** Masque ou tokenise les données sensibles de la cible avant qu'elles n'atteignent l'IA.
- **Plan d'attaque en parallèle.** Plusieurs workers travaillent sur un plan d'étapes persistant ; mettez en pause, reprenez et ajustez.
- **Analyse de code (SAST) assistée par IA.** Téléversez du code ou un dépôt et laissez l'IA traquer les failles.
- **IA locale optionnelle.** Activez un modèle local (Ollama) pour les tâches de support — résumés, lectures — afin d'économiser sur votre IA principale. Désactivée par défaut.
- **Statistiques d'utilisation.** Combien vous dépensez, vos outils les plus utilisés, et quelle part de la fenêtre de 5 heures de votre compte Claude vous avez consommée.
- **Tout sur le web.** Pas de CLI — une interface claire dans votre navigateur.

## Démarrage rapide

Prérequis : Docker (sous Windows : Docker Desktop + WSL2) et un abonnement Claude (Pro/Max).

```bash
git clone https://github.com/inakiSarobe/morochoAi.git
cd morochoAi
cp config.example.json config.json
bash scripts/docker-up.sh
```

Ouvrez http://localhost:8711 . Il tourne uniquement sur votre PC — rien n'est exposé au réseau.

## Connectez votre IA

morochoAi ne fournit aucun compte — vous utilisez le vôtre.

- **Claude (le moteur).** Dans l'application, allez dans **🔌 Claude Account** et suivez les étapes pour connecter votre abonnement Claude. Vous pouvez connecter plusieurs comptes pour exécuter des tâches en parallèle et voir l'utilisation de chacun. C'est ce qui alimente le pentest.
- **IA locale (support optionnel).** Dans **⚙ System → Local AI**, vous pouvez activer un modèle local (Ollama) pour des tâches de support comme résumer de longues sorties. Lorsqu'elle est désactivée, ces tâches utilisent votre compte Claude. Le pentest fonctionne de la même manière dans les deux cas.

## Comment ça marche

Interface web (FastAPI) → orchestrateur → Claude via un MCP de pentest interne → exécuteur isolé + pare-feu de données → preuves et rapports. Les RoE sont la limite stricte : l'IA ne sort jamais du périmètre que vous définissez. Un seul utilisateur administrateur (vous) ; aucune gestion d'utilisateurs, aucun compte de service.

## Sécurité et confidentialité

- Tourne uniquement en localhost : le serveur n'est pas exposé au réseau et rejette les requêtes provenant d'autres pages du navigateur.
- Utilisateur unique (vous, admin). Pas d'inscription, pas de multi-tenant.
- Exécuteur isolé et pare-feu de données activés par défaut.
- Aucun identifiant ni compte fourni — chacun utilise le sien.

## Usage responsable

morochoAi est un outil de sécurité offensive destiné aux tests autorisés. Ne l'utilisez pas contre des tiers sans autorisation. Les auteurs ne sont pas responsables d'une mauvaise utilisation.

## Licence

MIT — voir [LICENSE](../LICENSE).
