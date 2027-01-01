<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.svg" />
  <img alt="honeyenv — プロンプトインジェクションされたコーディングエージェントと wfx ボットを現行犯で捕捉" src="docs/hero-dark.svg" width="100%" />
</picture>

**`.env`、`.mcp.json`、CI ワークフローに本物そっくりの偽 AWS / Anthropic / OpenAI / GitHub カナリアキーを仕掛け、侵害された AI コーディングエージェントや `wfx` シークレット窃取ボットを現行犯で捕捉します。**

[![Live WASM Simulator](https://img.shields.io/badge/Live_WASM_Simulator-sagox.github.io%2Fhoneyenv-f59e0b?style=flat-square)](https://sagox.github.io/honeyenv/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[オンライン攻撃シミュレータ](https://sagox.github.io/honeyenv/) · [クイックスタート](#クイックスタート) · [English](README.md) | [简体中文](README.zh-CN.md) | **日本語**

</div>

---

![honeyenv WASM 攻撃シミュレータデモ](docs/screenshots/hero.gif)

## 主な機能（外部クレート 0 · 447 KB バイナリ · 70.8 KB WASM）

1. **HMAC-SHA256 カナリアトークン生成（`honeyenv arm`）：** `ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GITHUB_TOKEN`、`AWS_ACCESS_KEY_ID` 等のリアルなデコイ鍵を生成し、raw / Base64 / Hex / URL エンコードされた漏洩を即座に検証します。
2. **PreToolUse 実行前ブロック（`honeyenv hook install`）：** Claude Code 等のツール実行前にカナリアキーの外部送信をブロックします。
3. **ローカル HTTP トラップ & 無限ターピット（`honeyenv trap --tarpit`）：** 依存関係ゼロの HTTP ハニーポットとリアルタイムフォレンジック UI（`http://127.0.0.1:8787/`）、および 35 行の Cloudflare Worker（`honeyenv worker`）を生成します。
4. **5 ms 未満のサプライチェーン検査（`honeyenv scan`）：** 不可視 Unicode Tag 密輸（`U+E0000..U+E007F`）、HTML コメント注入、`wfx` 型 CI シークレット窃取、`.mcp.json` シェル実行を検出します（JSON / SARIF / SVG 対応）。
5. **改ざん検知可能な SHA-256 証拠台帳（`honeyenv ledger verify`）：** すべての検知イベントをハッシュチェーンで記録します。

## クイックスタート

```bash
npx honeyenv arm
npx honeyenv scan .
npx honeyenv hook install --project
npx honeyenv trap --tarpit
```
