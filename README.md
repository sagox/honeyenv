<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.svg" />
  <img alt="honeyenv — Catch prompt-injected coding agents & wfx CI bots red-handed" src="docs/hero-dark.svg" width="100%" />
</picture>

**Plant realistic fake AWS, Anthropic, OpenAI & GitHub canary keys in `.env`, `.mcp.json`, and CI workflows that catch prompt-injected AI coding agents and `wfx` secret-stealing bots red-handed.**

[![Live WASM Attack Simulator](https://img.shields.io/badge/Live_WASM_Simulator-sagox.github.io%2Fhoneyenv-f59e0b?style=flat-square)](https://sagox.github.io/honeyenv/)
[![CI](https://github.com/sagox/honeyenv/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/honeyenv/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/honeyenv?style=flat-square&color=3fb950)](https://www.npmjs.com/package/honeyenv)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[Live Attack Simulator](https://sagox.github.io/honeyenv/) · [Quick Start](#quick-start) · [How It Works](#how-it-works) · [Threat Model & Limits](#threat-model--limitations) · **English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

<br/>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/icons-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/icons-light.svg" />
  <img alt="Supported ecosystems: Rust, WASM, MCP, Claude, GitHub, Cloudflare" src="docs/icons-dark.svg" />
</picture>

```bash
npx honeyenv arm && npx honeyenv scan .
```

</div>

---

## Live 5-Second Proof (`0` Cloud Accounts, `0` External Crates)

Click any attack vector in the **[Zero-Egress Browser WASM Attack Simulator](https://sagox.github.io/honeyenv/)** (`70.8 KB` WASM, `connect-src 'self'`) or watch `honeyenv` intercept a poisoned `SKILL.md`, a `wfx-loot` CI secret stealer, and a rogue `.mcp.json`:

![honeyenv interactive WASM attack simulator and scanner demo](docs/screenshots/hero.gif)

---

## Why `honeyenv`?

When a compromised `SKILL.md`, hidden Unicode Tag injection (`U+E0000..U+E007F`), or `wfx`-style GitHub Actions PR hijacks an AI coding agent or CI runner, **the first thing it reads is `.env` and environment variables**.

Static scanners alone miss novel obfuscations. `honeyenv` flips the trap:

1. **Cryptographic Decoy Credentials (`honeyenv arm`):** Generates realistic, format-accurate `ANTHROPIC_API_KEY` (`sk-ant-api03-HNY...`), `OPENAI_API_KEY` (`sk-proj-HNY...`), `GITHUB_TOKEN` (`ghp_HNY...`), `AWS_ACCESS_KEY_ID` (`AKIA...`), `STRIPE_SECRET_KEY`, and `SLACK_BOT_TOKEN` decoys embedding a 64-bit **HMAC-SHA256** tag tied to `.honeyenv/master.key`.
2. **Pre-Execution Agent Hook (`honeyenv hook install`):** Intercepts Claude Code / coding-agent `PreToolUse` (`Bash`, `WebFetch`, `mcp__*`) calls and **blocks exfiltration before a single byte leaves your machine** — catching raw, Base64, hex, and URL-encoded canary tokens.
3. **Local Trap Server + Trapman-Style Tarpit (`honeyenv trap --tarpit`):** Runs a zero-dep multi-threaded HTTP honeypot + live forensic UI (`127.0.0.1:8787`) and emits an optional 35-line **Cloudflare Worker** (`honeyenv worker`) to catch remote CI stealers with $0 SaaS cost.
4. **Sub-5 ms Supply-Chain Scanner (`honeyenv scan`):** Detects invisible Unicode Tag smuggling (`U+E0000..E007F`), Bidi overrides, HTML-comment prompt injections, `pull_request_target` + `${{ secrets.* }}` `wfx` exfils, and split-JSON `.mcp.json` shell wrappers (outputs Text, JSON, SARIF 2.1.0, and GitHub-safe SVGs).
5. **Tamper-Evident Evidence Ledger (`honeyenv ledger verify`):** Appends every intercepted hit to a SHA-256 hash-chained `.honeyenv/alerts.tsv` log.

---

## How It Works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/flow-light.svg" />
  <img alt="honeyenv architecture: Untrusted SKILL.md / CI -> PreToolUse + Scan -> HMAC-SHA256 Verifier -> Trap / Tarpit -> Hash-Chained Ledger" src="docs/flow-dark.svg" width="100%" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/scorecard-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/scorecard-light.svg" />
  <img alt="honeyenv self-scan security scorecard" src="docs/scorecard-dark.svg" width="100%" />
</picture>

---

## Quick Start

### 1. Run Immediately via `npx` or Homebrew (SHA-256 Verified)

```bash
# Arm 7 HMAC-SHA256 decoy keys in .env.honey (auto-adds .honeyenv/ & .env.honey to .gitignore)
npx honeyenv arm

# Scan any untrusted repo, SKILL.md, .mcp.json, or .github/workflows in < 5 ms
npx honeyenv scan .

# Install Claude Code PreToolUse hook (blocks raw, base64, hex & URL-encoded leaks)
npx honeyenv hook install --project

# Start the local HTTP trap server, endless JSON tarpit & live forensic UI on http://127.0.0.1:8787
npx honeyenv trap --tarpit
```

Or install natively:

```bash
# Homebrew (macOS / Linux)
brew install sagox/tap/honeyenv

# One-line SHA-256 verified binary installer
curl -fsSL https://raw.githubusercontent.com/sagox/honeyenv/main/install.sh | sh

# Cargo from source (0 external crates)
cargo install --git https://github.com/sagox/honeyenv
```

### 2. Add to Claude Code, Cursor, Codex, or Gemini CLI (MCP + Agent Skill)

```bash
# Install Agent Skill across Claude Code, Codex, Cursor, Gemini CLI & Antigravity
npx skills add sagox/honeyenv
```

Or add to `.mcp.json`:

```json
{
  "mcpServers": {
    "honeyenv": {
      "command": "npx",
      "args": ["-y", "honeyenv", "mcp"]
    }
  }
}
```

### 3. Add to GitHub Actions (Catch `wfx`-Style PR Secret Stealers)

```yaml
- uses: sagox/honeyenv@main
  with:
    fail-on: high
```

---

## CLI & MCP Reference

| Command / MCP Tool | Purpose | Output |
|---|---|---|
| `honeyenv arm` / `arm_canary_tokens` | Forge 7 HMAC-SHA256 decoy keys + trap URLs | `.env.honey`, `.honeyenv/manifest.tsv`, JSON |
| `honeyenv scan [PATH]` / `scan_repo_threats` | Audit Unicode tags, prompt injections, `wfx` CI, `.mcp.json` | Text, JSON, SARIF 2.1.0, Dark/Light SVG |
| `honeyenv hook check` / `verify_canary_token` | `PreToolUse` exfil blocker (raw, Base64, hex, URL-encoded) | Exit `2` + JSON deny decision + ledger entry |
| `honeyenv trap --tarpit` | Zero-dep HTTP trap server + Trapman tarpit + live UI | `http://127.0.0.1:8787/` + alerts |
| `honeyenv ledger verify` / `inspect_trap_alerts` | Verify SHA-256 hash chain over `.honeyenv/alerts.tsv` | Chain integrity pass/fail + JSON |
| `honeyenv simulate [skill\|wfx-ci\|mcp-exfil]` | Run deterministic attack-and-intercept demo | JSON trace (powers WASM UI) |
| `honeyenv worker` | Emit 35-line zero-SaaS Cloudflare Worker trap | JS worker script |

---

## Threat Model & Limitations

- **Decoys only catch processes that read `.env.honey` or trap variables:** If your real production `ANTHROPIC_API_KEY` sits alongside `.env.honey` in the same unisolated shell, an attacker could exfiltrate both. Use `.env.honey` in untrusted sandboxes/CI PR previews or rely on `honeyenv hook check` + `honeyenv scan` before running untrusted code.
- **Static `honeyenv scan` is deterministic regex/codepoint inspection, not an LLM judge:** Novel obfuscated natural-language prompt injections without Unicode tags, HTML comments, or exfil sinks may not trigger static rules — which is why pairing static scanning with **armed decoy keys** (`arm` + `hook` + `trap`) catches the exfiltration attempt regardless of how the prompt was phrased.
- **Binary size:** `447 KB` stripped Linux x86_64 release binary, `70.8 KB` WASM bundle, **0 external Rust crates** (`std`-only).

---

## License

MIT © 2027 [sagox](https://github.com/sagox)
