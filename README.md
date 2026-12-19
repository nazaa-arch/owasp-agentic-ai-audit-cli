# OWASP Agentic AI Security Audit CLI

[![CI](https://github.com/nazaa-arch/owasp-agentic-ai-audit-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/owasp-agentic-ai-audit-cli/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Zero-dependency Python CLI auditing AI agent tool definitions, system prompts, and permission scopes against OWASP Top 10 for Agentic AI & LLM risks.

CLI keamanan Python tanpa dependensi eksternal untuk mengaudit definisi tool agen AI, *system prompt*, dan cakupan izin (*permission scopes*) berdasarkan risiko OWASP Top 10 untuk Agentic AI & LLM.

## Features / Fitur Utama

- **OWASP Agentic AI & LLM Risk Checks**:
  - **ASI01 / LLM01 — Prompt Injection Susceptibility**: Mendeteksi interpolasi input pengguna secara langsung (`{user_input}`, `{{query}}`) tanpa guardrail instruksi.
  - **ASI02 / LLM06 — Excessive Agency**: Menandai tool destruktif (`delete`, `drop`, `exec`, `shell`, `transfer_funds`, dll.) tanpa `requires_confirmation: true` serta wildcard permission (`*`, `admin:*`).
  - **ASI03 / LLM02 — Sensitive Information Disclosure**: Mendeteksi API key, token, atau password yang tertanam di system prompt atau konfigurasi tool.
  - **ASI04 / LLM03 — Supply Chain & Unpinned External Tools**: Menandai endpoint tool HTTP non-TLS (`http://`) atau paket/server MCP yang memakai `@latest` / tanpa versi tetap.
  - **ASI05 — Missing Human-in-the-Loop (HITL)**: Menandai `auto_approve: true` atau tidak adanya batas `max_steps` yang aman.
- **Risk Scoring & Reports**: Menghasilkan skor risiko (0–100), rating (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), dan laporan format JSON atau Markdown.

## Installation / Instalasi

```bash
git clone https://github.com/nazaa-arch/owasp-agentic-ai-audit-cli.git
cd owasp-agentic-ai-audit-cli
```

## Usage / Cara Penggunaan

```bash
# Audit manifest agen AI dalam format Markdown
python -m owasp_agent_audit.cli audit examples/sample_agent_manifest.json --format markdown

# Output JSON untuk CI/CD gate
python -m owasp_agent_audit.cli audit examples/sample_agent_manifest.json --format json --fail-on high
```

## Running Tests / Menjalankan Tes

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah
