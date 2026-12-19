<p align="center">
  <img src="site/assets/favicon.svg" alt="Vein Logo" width="64" height="64" />
</p>

<h1 align="center">Vein</h1>

<p align="center">
  <b>See what your backend really does before you ship.</b><br>
  Local HTTP &amp; PostgreSQL wire proxy · Live flow canvas · 60 runtime checks · 8-tool MCP bridge.
</p>

<p align="center">
  <a href="https://ifnuu01.github.io/Vein/"><img alt="Website" src="https://img.shields.io/badge/Website-ifnuu01.github.io%2FVein-white?style=for-the-badge&color=1a1e27&labelColor=0f1115"></a>
  <a href="https://ifnuu01.github.io/Vein/docs/"><img alt="Docs" src="https://img.shields.io/badge/Docs-Read%20Docs-white?style=for-the-badge&color=1a1e27&labelColor=0f1115"></a>
  <a href="https://www.npmjs.com/package/vein-cli"><img alt="npm" src="https://img.shields.io/badge/npm-vein--cli%20v0.1.0-white?style=for-the-badge&color=1a1e27&labelColor=0f1115"></a>
  <img alt="Runtime Checks" src="https://img.shields.io/badge/Checks-60%20Rules%20%2F%205%20Packs-1a1e27?style=for-the-badge&labelColor=0f1115">
  <a href="./LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-1a1e27?style=for-the-badge&labelColor=0f1115"></a>
</p>

<br>

<p align="center">
  <a href="https://ifnuu01.github.io/Vein/">
    <img src="site/assets/og-image.png" alt="Vein - Live runtime flow inspector for local HTTP and PostgreSQL apps" width="100%">
  </a>
</p>

## Features

- **Zero-Code Wire Proxies**: Sits on local `127.0.0.1` HTTP and PostgreSQL wire traffic (TLS/SNI, extended protocol, transaction state, row counts, `COPY`, `CancelRequest`, optional `sqlcommenter`) across any language, framework, or ORM.
- **Live Flow Canvas (`vein ui`)**: Trace requests end-to-end across **Single Trace**, **App Map**, **Feature Flow**, and side-by-side **Capture Diff** views with inline `EXPLAIN` plans and Markdown/Mermaid/HTML export.
- **60 Automated Runtime Checks across 5 Packs**: Continuously audits live traffic across **Security** (`17`), **Integrity** (`18`), **Database / PG & ORM** (`15`), **Hygiene** (`4`), and **AI Agentic** (`6`) rules scored as Critical, High, or Performance.
- **Redaction on Write**: Masks sensitive headers, query parameters, JWT/API tokens, JSON payload attributes, and SQL bind parameters automatically before persisting into `.vein/vein.db` (SQLite WAL).
- **CI Budgets & Standalone Reports**: Enforce per-route SQL count and latency thresholds in CI with `vein check --baseline before --capture after --fail-on high`, or generate self-contained HTML diffs and OTLP/JSON exports with `vein report`.
- **8-Tool MCP Bridge (`vein mcp`)**: Exposes `get_status`, `start_capture`, `stop_capture`, `get_findings`, `get_request`, `compare_captures`, `list_captures`, and `verify_fix` to Claude Code, Cursor, and Antigravity.

## How It Works

Your local app and browser route HTTP requests and database connections through Vein's local proxy listeners, feeding correlated traces and findings into both the interactive flow canvas and your AI coding agent:

```text
Browser & Frontend ──▶ HTTP Reverse Proxy ──┐
Backend Service    ──▶ PG Wire Proxy      ──┼──▶ Vein Engine & SQLite Store ──▶ Live Flow Canvas / MCP / CI Gate
AI Coding Agent    ◀────────────────────────┘
                         (8 MCP tools)
```

### Workspace Architecture

```text
Vein/
├── crates/
│   ├── vein-core/    # Event model, redaction, normalization, correlator, 60 rules, diff, vein.yml config
│   ├── vein-store/   # SQLite (WAL + incremental auto_vacuum), capture windows, findings storage
│   ├── vein-http/    # Local HTTP reverse proxy and streaming payload scanner
│   ├── vein-pg/      # PostgreSQL wire codec, session state machine, TLS + SNI listener
│   ├── vein-mcp/     # MCP Streamable HTTP server + stdio bridge (8 tools)
│   └── vein-cli/     # Single binary `vein`: daemon, proxy runner, UI server, check/report CLI
├── ui/               # Embedded Svelte 5 Flow Canvas & inspection UI
├── packages/
│   └── vein-cli/     # npm CLI wrapper (downloads & verifies GitHub Release binary)
└── site/             # Landing page deployed to GitHub Pages (https://ifnuu01.github.io/Vein/)
```

## Download

Get the latest prebuilt binaries for **Windows (x64)**, **macOS (Apple Silicon & Intel)**, and **Linux (x64 & arm64)** from **[GitHub Latest Release](https://github.com/ifnuu01/Vein/releases/latest)** or browse **[All Releases](https://github.com/ifnuu01/Vein/releases)**:

| Platform | Archive | Notes |
|---|---|---|
| Windows (`x86_64`) | `vein-v0.1.0-x86_64-pc-windows-msvc.zip` | Contains `vein.exe` with embedded Web UI |
| macOS (`arm64`) | `vein-v0.1.0-aarch64-apple-darwin.tar.gz` | Apple Silicon binary (`vein`) |
| macOS (`x86_64`) | `vein-v0.1.0-x86_64-apple-darwin.tar.gz` | Intel Mac binary (`vein`) |
| Linux (`x86_64`) | `vein-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` | x86_64 GNU Linux binary (`vein`) |
| Linux (`arm64`) | `vein-v0.1.0-aarch64-unknown-linux-gnu.tar.gz` | arm64 GNU Linux binary (`vein`) |
| Checksums | `SHA256SUMS.txt` | SHA256 verification digests |

## Quick Start

Try the UI immediately with bundled sample data (no PostgreSQL setup required), or point Vein at your local app:

```bash
# Try the interactive demo with bundled sample traces
npx vein-cli demo

# Install globally via npm (Windows x64, macOS arm64, Linux x64)
npm install -g vein-cli

# Start proxying your local app and Postgres
vein start --upstream http://127.0.0.1:3000 --pg-upstream 127.0.0.1:5432

# Or build & install from source with Cargo
cargo install --git https://github.com/ifnuu01/Vein vein-cli

# Print MCP client config for Claude Code / Cursor / Antigravity
vein mcp --print-config

# Enforce runtime budgets & compare before/after captures in CI
vein check --baseline before --capture after --fail-on high
```

<details>
<summary><b>Building From Source</b></summary>
<br>

Requires Rust (2024 edition) and Node.js 20+ (to bundle the embedded `ui/` assets before compiling `vein-cli`).

```bash
# Clone repository
git clone https://github.com/ifnuu01/Vein.git
cd Vein

# Build embedded Web UI bundle
cd ui
npm install
npm run build
cd ..

# Run workspace tests & compile vein binary
cargo test --workspace
cargo build --release -p vein-cli
```

</details>

## License

MIT - see [LICENSE](./LICENSE).
