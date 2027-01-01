<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.svg" />
  <img alt="honeyenv — 捕获提示词注入 AI 编程代理与 wfx CI 窃密机器人的蜜罐密钥" src="docs/hero-dark.svg" width="100%" />
</picture>

**在 `.env`、`.mcp.json` 和 CI 工作流中埋入逼真的伪造 AWS、Anthropic、OpenAI 与 GitHub 诱饵密钥，当场抓获被提示词注入的 AI 编程代理和 `wfx` 窃密机器人。**

[![在线 WASM 攻击模拟器](https://img.shields.io/badge/在线_WASM_攻击模拟器-sagox.github.io%2Fhoneyenv-f59e0b?style=flat-square)](https://sagox.github.io/honeyenv/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[在线攻击模拟器](https://sagox.github.io/honeyenv/) · [快速开始](#快速开始) · [English](README.md) | **简体中文** | [日本語](README.ja.md)

</div>

---

![honeyenv WASM 攻击模拟器演示](docs/screenshots/hero.gif)

## 核心能力（零外部依赖 Rust · 447 KB 二进制 · 70.8 KB WASM）

1. **HMAC-SHA256 密码学诱饵密钥（`honeyenv arm`）：** 生成格式完全逼真的 `ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GITHUB_TOKEN`、`AWS_ACCESS_KEY_ID`、`STRIPE_SECRET_KEY`、`SLACK_BOT_TOKEN`，无需联网即可校验任意泄露的 raw / Base64 / Hex / URL 编码密钥。
2. **AI 代理执行前拦截钩子（`honeyenv hook install`）：** 接入 Claude Code `PreToolUse` 钩子，在 `curl` / `Bash` / MCP 外传任何诱饵密钥前毫秒级阻断。
3. **本地 HTTP 蜜罐与无限分页焦油坑（`honeyenv trap --tarpit`）：** 零依赖多线程 HTTP 蜜罐服务器 + 实时取证控制台（`http://127.0.0.1:8787/`），并可一键生成 35 行免费 Cloudflare Worker 脚本（`honeyenv worker`）。
4. **亚 5 毫秒供应链扫描器（`honeyenv scan`）：** 检测隐藏 Unicode Tag 走私（`U+E0000..U+E007F`）、HTML 注释注入、`wfx` 风格 GitHub Actions 窃密以及 `.mcp.json` Shell 包装攻击，支持 JSON / SARIF 2.1.0 / SVG 输出。
5. **防篡改 SHA-256 哈希链证据账本（`honeyenv ledger verify`）：** 每次拦截记录均签名串联，防止攻击者篡改本地日志。

## 快速开始

```bash
# 生成 7 个 HMAC-SHA256 诱饵密钥到 .env.honey
npx honeyenv arm

# 扫描当前仓库的 SKILL.md / .mcp.json / GitHub Actions
npx honeyenv scan .

# 为 Claude Code 安装 PreToolUse 防外传钩子
npx honeyenv hook install --project

# 启动本地蜜罐服务器与实时取证面板
npx honeyenv trap --tarpit
```

## 威胁模型与限制

- 建议在沙箱、PR 预览或高风险第三方仓库中使用 `.env.honey` 与 `honeyenv hook`；请勿与真实生产密钥混放在无隔离环境。
- 静态扫描聚焦 Unicode 隐藏字符、HTML 注释和 CI/MCP 危险模式，与诱饵密钥动态拦截配合使用效果最佳。
