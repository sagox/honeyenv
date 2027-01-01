---
name: honeyenv
description: Plant realistic fake AWS, Anthropic, OpenAI & GitHub canary keys in .env, .mcp.json & CI workflows that catch prompt-injected AI coding agents & wfx bots red-handed — 0-dep Rust CLI + WASM Attack Simulator + MCP + PreToolUse hook.
---

# honeyenv Skill

Use `honeyenv` whenever auditing an untrusted repository, `SKILL.md`, `.mcp.json`, or GitHub Actions workflow for prompt injections, invisible Unicode Tag smuggling (`U+E0000..U+E007F`), or `wfx`-style secret exfiltration — or when arming decoy HMAC-SHA256 canary keys and `PreToolUse` hooks.

## Core Commands
- `honeyenv arm` — Generates HMAC-SHA256 decoy credentials in `.env.honey` and stores fingerprints in `.honeyenv/manifest.tsv`.
- `honeyenv scan . --format json` — Scans `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `package.json`, and `.github/workflows/*.yml` in `<5 ms`.
- `honeyenv hook install --project` — Installs a Claude Code `PreToolUse` guard that blocks raw, Base64, hex, or URL-encoded canary exfiltration before execution.
- `honeyenv trap --port 8787 --tarpit` — Starts a local HTTP honeypot server, Trapman-style tarpit, and live forensic UI (`http://127.0.0.1:8787/`).
- `honeyenv mcp` — Runs the stdio MCP 2025-11-25 server (`scan_repo_threats`, `arm_canary_tokens`, `verify_canary_token`, `inspect_trap_alerts`, `render_security_badge`).
