<div align="center">

# 🧭 morochoAi

**基于浏览器的 AI 辅助渗透测试。**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](../LICENSE) ![runs](https://img.shields.io/badge/runs-localhost-blue.svg) ![mode](https://img.shields.io/badge/mode-single%20user-orange.svg)

**Languages:** [English](../README.md) · [Español](README.es.md) · [Português](README.pt.md) · **中文** · [Français](README.fr.md) · [日本語](README.ja.md)

</div>

---

morochoAi 是一个红队框架，它编排 Claude 来发现、分析并验证你有授权测试的系统中的漏洞——从设计之初就内置了范围规则、隔离和证据留存。你描述目标，AI 便会规划、执行并串联各项测试，而你可以实时观看，并随时暂停或进行引导。

> ⚠️ **仅限授权使用。** 只能针对你拥有的系统，或你已获得**明确书面许可**的系统使用 morochoAi（你自己的基础设施、允许测试的漏洞赏金项目，或有合同的委托测试）。未经授权的使用属于违法行为，后果完全由你自行承担。

## 功能特性

- **一句指令，一次渗透测试。** 描述目标，AI 就会制定计划、执行并串联测试——全程实时展示。
- **交战规则（RoE）。** 你设定范围、排除项、测试凭据和禁用的攻击方式。AI 会始终留在该边界之内（由一个强制性的安全钩子来执行）。
- **带证据的发现。** 每个漏洞都与证明它的证据（请求、输出、截图）绑定，并附带 CVSS 严重性评级。
- **隔离的执行器。** 命令以无特权用户身份运行，永远看不到你的密钥。
- **数据防火墙。** 在目标的敏感数据到达 AI 之前，对其进行屏蔽或令牌化。
- **并行攻击计划。** 多个工作单元在一个持久化的步骤计划上协同工作；可暂停、恢复和调整。
- **AI 辅助的代码分析（SAST）。** 上传代码或代码仓库，让 AI 搜寻缺陷。
- **可选的本地 AI。** 开启一个本地模型（Ollama）来处理辅助任务——摘要、阅读——以节省你的主 AI 用量。默认关闭。
- **用量统计。** 你花了多少、最常用的工具，以及你已用掉多少 Claude 的 5 小时窗口。
- **全程网页操作。** 没有命令行——浏览器里一个简洁的界面。

## 快速开始

要求：Docker（在 Windows 上：Docker Desktop + WSL2）以及一个 Claude 订阅（Pro/Max）。

```bash
git clone https://github.com/inakiSarobe/morochoAi.git
cd morochoAi
cp config.example.json config.json
bash scripts/docker-up.sh
```

打开 http://localhost:8711 。它只在你的电脑上运行——不会向网络暴露任何内容。

## 连接你的 AI

morochoAi 不附带任何账户——你使用自己的账户。

- **Claude（引擎）。** 在应用中，进入 **🔌 Claude Account**，按照步骤连接你的 Claude 订阅。你可以连接多个账户以并行运行任务，并查看每个账户的用量。渗透测试正是由它驱动的。
- **本地 AI（可选的辅助）。** 在 **⚙ System → Local AI** 中，你可以开启一个本地模型（Ollama）来处理辅助任务，例如为冗长的输出生成摘要。关闭时，这些任务会使用你的 Claude 账户。无论哪种方式，渗透测试都照常工作。

## 工作原理

网页界面（FastAPI）→ 编排器 → 通过内部渗透测试 MCP 调用 Claude → 隔离执行器 + 数据防火墙 → 证据与报告。RoE 是硬性边界：AI 绝不会越出你所定义的范围。只有一个管理员用户（你）；没有用户管理，也没有服务账户。

## 安全与隐私

- 仅在 localhost 上运行：服务器不向网络暴露，并会拒绝来自其他浏览器页面的请求。
- 单一用户（你，管理员）。无注册，无多租户。
- 隔离执行器和数据防火墙默认开启。
- 不捆绑任何凭据或账户——每个人都使用自己的。

## 负责任地使用

morochoAi 是一款用于授权测试的攻击性安全工具。未经许可，请勿对第三方使用。作者不对任何滥用行为负责。

## 许可证

MIT — 参见 [LICENSE](../LICENSE)。
