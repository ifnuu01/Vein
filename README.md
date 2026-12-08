# Vein

**See the live flow inside your AI-built app.**

Vein is a lightweight, **cross-platform** runtime flow inspector, automated anti-pattern auditor, and visual QA reporter for local development — shipped as a **single Rust binary (`vein`) with an embedded Svelte 5 Web UI** that runs natively on **Windows, macOS, and Linux** (including WSL2) with zero OS lock-in.

---

## Why Vein?

AI coding assistants can generate dozens of files in minutes, making applications look functional on screen while hiding serious runtime issues underneath: N+1 SQL queries, duplicate `useEffect` fetch storms, missing auth guards, sensitive payload leaks, and slow endpoints — none of which show up in basic terminal logs.

Vein sits transparently on your local HTTP and database wire (zero code changes, zero SDK lock-in) to reveal what your application actually executes.

## Core Capabilities

- **Zero-Code Wire Proxy (Language-Agnostic):** Local HTTP + PostgreSQL / MySQL / MariaDB / Redis wire proxies that work with any stack (Next.js, Vite, Express, Laravel, Python, Go, Rust, Docker) without modifying application code.
- **Action-Scoped Live Flow Canvas:** Clean, real-time visual flow maps per user action (`Browser -> HTTP API -> SQL & Redis`) with Detailed (default) and Compact views.
- **Real-Time Runtime Audit Engine (0 Token):** Automatic detection and Flow Health Score (`0-100`) for N+1 SQL storms, duplicate fetches, slow queries/endpoints, missing auth on mutations, sensitive field leaks, payload bloat, and double-submit race conditions.
- **Before vs After Flow Diff:** Pin baseline flows before AI edits/refactors and verify measurable improvements or catch regressions immediately.
- **Visual QA Reports & Built-in MCP Server:** Export verified Markdown reports (`.md` with screenshots and execution-accurate Mermaid flow diagrams) and expose runtime audit context directly to Claude Code, Cursor, or Antigravity via `vein mcp`.

## Architecture

```text
Vein/
├── crates/
│   ├── vein-core/   # Cross-platform Rust engine: HTTP/DB Wire Proxy, Audit, Diff, SQLite, Report .md, MCP
│   └── vein-cli/    # Single binary `vein`: proxy server + embedded Svelte 5 Web UI + `vein mcp`
└── ui/              # Svelte 5 + Vite interactive flow canvas & detailed inspector (HTTP + WebSocket)
```

## Roadmap

- **v0.1 (MVP):** Cross-platform Rust HTTP + PostgreSQL/MySQL/Redis wire proxies, embedded Svelte 5 Action Flow Canvas, Detailed Inspector, 6-rule Runtime Audit Engine, Copy AI Fix Context, and Markdown flow report export.
- **v0.2:** Before vs After Flow Diff, auto-screenshot timeline correlation, built-in local MCP Server (`vein mcp`), and automated cross-platform releases (Windows, macOS, Linux).

## License

MIT — see [LICENSE](./LICENSE).
